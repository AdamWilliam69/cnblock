#!/bin/bash
#
# cnblock.sh - VPS 出站封锁: 大陆 IP 段(IPv4/IPv6) + 精细化域名封禁
#
# 域名封禁采用三层机制:
#   1) DNS 黑洞 (dnsmasq)   - 本机解析该域名(含所有子域名)直接返回空地址, 最优先/最精确
#   2) SNI 过滤 (iptables string match on tcp/443) - 即使绕过本机DNS直连IP,
#      只要 TLS ClientHello 里带明文域名就能拦, 不依赖IP列表新鲜度
#   3) IP 兜底 (ipset)      - 定期把域名解析结果也丢进 ipset, 双保险
#
# 用法 (大陆出口封锁, 原有功能不变):
#   sudo ./cnblock.sh install     首次安装 (默认关闭状态)
#   sudo cnblock open             开启封锁
#   sudo cnblock close             关闭封锁 (数据保留, 可秒开)
#   sudo cnblock update           刷新CN IP段 + 重新生成域名规则
#   sudo cnblock status           查看状态
#   sudo cnblock test             自检 (dig + curl 探测样例域名)
#   sudo cnblock uninstall        彻底卸载
#
# 用法 (端口防火墙, 新增):
#   sudo cnblock fw install            安装 (自动放行当前SSH端口, 默认关闭状态)
#   sudo cnblock fw on / off           开启/关闭防火墙 (关闭=不过滤, 数据保留)
#   sudo cnblock fw allow <端口>[/tcp|udp]   放行端口, 不写协议默认tcp+udp都放行
#   sudo cnblock fw deny  <端口>[/tcp|udp]   取消放行
#   sudo cnblock fw status             查看放行列表与规则
#   sudo cnblock fw uninstall          卸载
#
# 用法 (fail2ban, 新增):
#   sudo cnblock f2b install           安装并启用 sshd jail
#   sudo cnblock f2b on / off          开启/关闭 fail2ban 服务
#   sudo cnblock f2b bantime <时长>     设置封禁时长, 如 600 / 10m / 1h / 1d
#   sudo cnblock f2b banned            查看当前被封禁的IP
#   sudo cnblock f2b status            查看fail2ban运行状态
#   sudo cnblock f2b uninstall         卸载
#
# 局限性说明(诚实告知, 不要假设它是万能的):
#   - SNI 过滤对 QUIC/HTTP3 (UDP 443) 无效, 因为其 ClientHello 本身是加密的
#   - SNI 匹配是子串匹配, 极小概率误伤域名里包含该子串的其他站点
#   - 若目标启用了 ECH (Encrypted Client Hello), SNI 也会被加密, 该层会失效,
#     此时仍有 DNS 黑洞 + IP 兜底两层
#
set -uo pipefail

CONF_DIR=/etc/cnblock
IPV4_ZONE="$CONF_DIR/cn_ipv4.zone"
IPV6_ZONE="$CONF_DIR/cn_ipv6.zone"
DOMAIN_FILE="$CONF_DIR/domains.txt"
STATE_FILE="$CONF_DIR/state"
DNSMASQ_CONF=/etc/dnsmasq.d/cnblock-domains.conf
RESOLV_BACKUP="$CONF_DIR/resolv.conf.orig"
LOCK_FILE=/var/run/cnblock.lock

IPSET4=cn_ipv4
IPSET6=cn_ipv6
DOMSET4=cn_dom_v4
DOMSET6=cn_dom_v6
CHAIN=CNBLOCK

FW_CHAIN=FWIN
FW_PORTS_FILE="$CONF_DIR/fw_ports.txt"
FW_STATE_FILE="$CONF_DIR/fw_state"

F2B_JAIL_LOCAL=/etc/fail2ban/jail.local

SELF_PATH="$(readlink -f "$0")"
LINK_PATH=/usr/local/bin/cnblock

log()  { echo "[$(date '+%H:%M:%S')] [+] $*"; }
warn() { echo "[$(date '+%H:%M:%S')] [!] $*" >&2; }
die()  { warn "$*"; exit 1; }

need_root() { [ "$(id -u)" -eq 0 ] || die "请用 root 运行 (sudo $0 $*)"; }

acquire_lock() {
    exec 200>"$LOCK_FILE"
    flock -n 200 || die "已有 cnblock 实例在运行, 稍后再试"
}

# ---------- 依赖安装 ----------

install_deps() {
    log "安装依赖..."
    apt update -qq
    apt install -y ipset iptables-persistent dnsutils curl dnsmasq >/dev/null
    modprobe xt_string 2>/dev/null || true
    lsmod | grep -q xt_string || iptables -m string --help >/dev/null 2>&1 \
        || warn "内核可能不支持 xt_string 模块, SNI 过滤这层会失效, 但DNS黑洞+IP兜底仍生效"
}

write_default_domain_list() {
    if [ ! -f "$DOMAIN_FILE" ]; then
        cat > "$DOMAIN_FILE" <<'EOF'
# 每行一个域名(裸域名即可, 自动覆盖其子域名), # 开头为注释
baidu.com
qq.com
weibo.com
taobao.com
jd.com
aliyun.com
163.com
EOF
        log "已生成默认域名列表: $DOMAIN_FILE (按需增删后跑 cnblock update)"
    fi
}

read_domains() {
    grep -Ev '^\s*(#|$)' "$DOMAIN_FILE" | sed 's/\s*#.*//; s/^\s*//; s/\s*$//' | sort -u
}

# ---------- IP 段(国家级)----------

fetch_cn_ip_lists() {
    log "下载大陆 IPv4 段..."
    if ! curl -fsSL --retry 3 --connect-timeout 10 -o "$IPV4_ZONE.tmp" \
        https://www.ipdeny.com/ipblocks/data/countries/cn.zone; then
        warn "ipdeny IPv4 下载失败, 尝试 APNIC 备用源..."
        curl -fsSL --retry 3 --connect-timeout 10 \
            https://ftp.apnic.net/stats/apnic/delegated-apnic-latest \
            | awk -F'|' '$2=="CN" && $3=="ipv4" {printf "%s/%d\n",$4,32-log($5)/log(2)}' \
            > "$IPV4_ZONE.tmp" || true
    fi
    [ -s "$IPV4_ZONE.tmp" ] && mv "$IPV4_ZONE.tmp" "$IPV4_ZONE" || warn "IPv4 段获取失败, 沿用旧文件(如有)"

    log "下载大陆 IPv6 段..."
    curl -fsSL --retry 3 --connect-timeout 10 -o "$IPV6_ZONE.tmp" \
        https://www.ipdeny.com/ipv6/ipaddresses/ipv6-cn.zone \
        && mv "$IPV6_ZONE.tmp" "$IPV6_ZONE" \
        || warn "IPv6 段获取失败, 沿用旧文件(如有)"
}

load_ipset_from_file() {
    local setname=$1 family=$2 file=$3
    ipset create "$setname" hash:net family "$family" -exist
    if [ -s "$file" ]; then
        { echo "create $setname hash:net family $family -exist"
          echo "flush $setname"
          grep -Ev '^\s*(#|$)' "$file" | sed "s/^/add $setname /"
        } | ipset restore -exist
    fi
}

# ---------- 域名层: DNS 黑洞 ----------

setup_dnsmasq_base() {
    if [ ! -f /etc/dnsmasq.d/00-cnblock-base.conf ]; then
        cat > /etc/dnsmasq.d/00-cnblock-base.conf <<'EOF'
no-resolv
listen-address=127.0.0.1
bind-interfaces
cache-size=1000
server=1.1.1.1
server=8.8.8.8
EOF
    fi
    systemctl enable dnsmasq >/dev/null 2>&1 || true
}

RESOLVED_MARKER="$CONF_DIR/resolved_was_active"

# systemd-resolved 的 per-link DNS(来自DHCP/netplan)优先级高于全局 DNS= 设置,
# drop-in 方式在很多云镜像上会被网卡自己的DNS设置绕过。为保证域名黑洞100%生效,
# 这里直接停用 systemd-resolved, 让 dnsmasq 独占本机 DNS, 并给 resolv.conf 加锁,
# 防止 cloud-init / netplan apply / DHCP续租 把它改回去。
ensure_resolver_points_to_dnsmasq() {
    if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
        log "检测到 systemd-resolved, 停用它并让 dnsmasq 独占DNS (避免per-link DNS绕过黑洞)..."
        touch "$RESOLVED_MARKER"
        systemctl stop systemd-resolved
        systemctl mask systemd-resolved
    fi

    if [ ! -f "$RESOLV_BACKUP" ]; then
        chattr -i /etc/resolv.conf 2>/dev/null || true
        cp -L /etc/resolv.conf "$RESOLV_BACKUP" 2>/dev/null || true
    fi

    chattr -i /etc/resolv.conf 2>/dev/null || true
    rm -f /etc/resolv.conf
    echo "nameserver 127.0.0.1" > /etc/resolv.conf
    if chattr +i /etc/resolv.conf 2>/dev/null; then
        log "已锁定 /etc/resolv.conf (chattr +i), 防止被其他服务覆盖"
    else
        warn "文件系统不支持 chattr, resolv.conf 未加锁, 网络重启时请留意是否被改回去"
    fi
}

restore_resolver() {
    chattr -i /etc/resolv.conf 2>/dev/null || true
    if [ -f "$RESOLV_BACKUP" ]; then
        rm -f /etc/resolv.conf
        cp "$RESOLV_BACKUP" /etc/resolv.conf
    fi
    if [ -f "$RESOLVED_MARKER" ]; then
        systemctl unmask systemd-resolved 2>/dev/null || true
        systemctl start systemd-resolved 2>/dev/null || true
        rm -f "$RESOLVED_MARKER"
    fi
}

write_dnsmasq_domain_conf() {
    log "生成 DNS 黑洞规则..."
    : > "$DNSMASQ_CONF.tmp"
    while read -r d; do
        echo "address=/$d/0.0.0.0" >> "$DNSMASQ_CONF.tmp"
        echo "address=/$d/::"      >> "$DNSMASQ_CONF.tmp"
    done < <(read_domains)
    mv "$DNSMASQ_CONF.tmp" "$DNSMASQ_CONF"
}

# ---------- 域名层: SNI 过滤 + IP 兜底 ----------

resolve_domains_to_ipset() {
    log "解析域名到 IP 作为兜底..."
    ipset create "$DOMSET4" hash:ip family inet -exist
    ipset create "$DOMSET6" hash:ip family inet6 -exist
    ipset flush "$DOMSET4"
    ipset flush "$DOMSET6"
    while read -r d; do
        for ip in $(dig +short A "$d" @1.1.1.1 2>/dev/null); do
            [[ "$ip" =~ ^[0-9.]+$ ]] && ipset add "$DOMSET4" "$ip" -exist 2>/dev/null
        done
        for ip6 in $(dig +short AAAA "$d" @1.1.1.1 2>/dev/null); do
            ipset add "$DOMSET6" "$ip6" -exist 2>/dev/null
        done
    done < <(read_domains)
}

apply_sni_rules() {
    local ipt=$1
    while read -r d; do
        $ipt -A "$CHAIN" -p tcp --dport 443 -m string --string "$d" --algo bm -j DROP
    done < <(read_domains)
}

# ---------- 链 / 规则 ----------

ensure_chain() {
    for ipt in iptables ip6tables; do
        $ipt -N "$CHAIN" 2>/dev/null || true
        $ipt -C OUTPUT -j "$CHAIN" 2>/dev/null || $ipt -A OUTPUT -j "$CHAIN"
    done
    if iptables -L DOCKER-USER >/dev/null 2>&1; then
        iptables -C DOCKER-USER -j "$CHAIN" 2>/dev/null || iptables -I DOCKER-USER -j "$CHAIN"
    fi
}

save_rules() {
    ipset save > /etc/ipset.conf
    netfilter-persistent save >/dev/null 2>&1 || {
        iptables-save > /etc/iptables/rules.v4
        ip6tables-save > /etc/iptables/rules.v6
    }
}

do_open() {
    write_dnsmasq_domain_conf
    ensure_resolver_points_to_dnsmasq
    systemctl restart dnsmasq

    iptables -F "$CHAIN"
    ip6tables -F "$CHAIN"
    # 国家 IP 段
    iptables  -A "$CHAIN" -m set --match-set "$IPSET4" dst -j DROP
    ip6tables -A "$CHAIN" -m set --match-set "$IPSET6" dst -j DROP
    # 域名解析IP兜底
    iptables  -A "$CHAIN" -m set --match-set "$DOMSET4" dst -j DROP
    ip6tables -A "$CHAIN" -m set --match-set "$DOMSET6" dst -j DROP
    # SNI 精细过滤
    apply_sni_rules iptables
    apply_sni_rules ip6tables

    echo open > "$STATE_FILE"
    save_rules
    log "已开启封锁: 国家IP段 + DNS黑洞(${DNSMASQ_CONF}) + SNI过滤 + IP兜底 (IPv4+IPv6)"
}

do_close() {
    iptables -F "$CHAIN" 2>/dev/null || true
    ip6tables -F "$CHAIN" 2>/dev/null || true
    rm -f "$DNSMASQ_CONF"
    systemctl restart dnsmasq 2>/dev/null || true
    restore_resolver
    echo closed > "$STATE_FILE"
    save_rules
    log "已关闭封锁 (ipset/域名列表数据保留, 随时 open 秒开)"
}

do_status() {
    local state="unknown"
    [ -f "$STATE_FILE" ] && state=$(cat "$STATE_FILE")
    echo "状态: $state"
    echo "域名条数: $(read_domains | wc -l)"
    echo "国家IPv4段数: $(ipset list "$IPSET4" 2>/dev/null | grep -c '^[0-9]')"
    echo "国家IPv6段数: $(ipset list "$IPSET6" 2>/dev/null | grep -c '^[0-9a-f]')"
    echo "域名解析IPv4兜底数: $(ipset list "$DOMSET4" 2>/dev/null | grep -c '^[0-9]')"
    echo "域名解析IPv6兜底数: $(ipset list "$DOMSET6" 2>/dev/null | grep -c '^[0-9a-f]')"
    echo "DNS黑洞规则: $( [ -f "$DNSMASQ_CONF" ] && wc -l < "$DNSMASQ_CONF" || echo 0 ) 条"
    echo "当前 resolv.conf: $(cat /etc/resolv.conf 2>/dev/null | tr '\n' ' ')"
    echo "---- $CHAIN 链规则数 ----"
    echo "iptables : $(iptables -L "$CHAIN" -n 2>/dev/null | grep -c DROP)"
    echo "ip6tables: $(ip6tables -L "$CHAIN" -n 2>/dev/null | grep -c DROP)"
}

do_test() {
    local sample
    sample=$(read_domains | head -n1)
    [ -z "$sample" ] && die "域名列表为空"
    echo "== 测试域名: $sample =="
    echo "-- DNS 解析结果 (预期: 0.0.0.0 / :: 说明黑洞生效) --"
    dig +short A "$sample"
    dig +short AAAA "$sample"
    echo "-- curl 直连测试 (预期: 超时/失败) --"
    timeout 5 curl -sS -o /dev/null -w "HTTP %{http_code}\n" "https://$sample" || echo "连接失败 (符合预期)"
}

# ---------- 端口防火墙 (新增, 独立于CN封锁功能) ----------
#
# 设计要点: FWIN 链只用 RETURN (不用ACCEPT) 放行允许的端口, 只在链尾用DROP兜底。
# 这样无论 fail2ban 的封禁链插在 FWIN 前面还是后面, 都不会出现"端口放行规则
# 提前ACCEPT导致fail2ban的封禁被跳过"的顺序冲突, 两者可以安全共存。

fw_detect_ssh_port() {
    local p
    p=$(grep -Ei '^\s*Port\s+[0-9]+' /etc/ssh/sshd_config 2>/dev/null | awk '{print $2}' | head -n1)
    echo "${p:-22}"
}

fw_ensure_chain() {
    for ipt in iptables ip6tables; do
        $ipt -N "$FW_CHAIN" 2>/dev/null || true
        $ipt -C INPUT -j "$FW_CHAIN" 2>/dev/null || $ipt -I INPUT 1 -j "$FW_CHAIN"
    done
}

fw_apply_rules() {
    fw_ensure_chain
    iptables  -F "$FW_CHAIN" 2>/dev/null || true
    ip6tables -F "$FW_CHAIN" 2>/dev/null || true

    local state="off"
    [ -f "$FW_STATE_FILE" ] && state=$(cat "$FW_STATE_FILE")
    [ "$state" = "on" ] || return 0

    iptables  -A "$FW_CHAIN" -i lo -j RETURN
    ip6tables -A "$FW_CHAIN" -i lo -j RETURN
    iptables  -A "$FW_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    ip6tables -A "$FW_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    iptables  -A "$FW_CHAIN" -p icmp -j RETURN
    ip6tables -A "$FW_CHAIN" -p ipv6-icmp -j RETURN

    [ -f "$FW_PORTS_FILE" ] || : > "$FW_PORTS_FILE"
    while read -r rule; do
        [[ -z "$rule" || "$rule" == \#* ]] && continue
        local port=${rule%/*} proto=${rule#*/}
        iptables  -A "$FW_CHAIN" -p "$proto" --dport "$port" -j RETURN
        ip6tables -A "$FW_CHAIN" -p "$proto" --dport "$port" -j RETURN
    done < "$FW_PORTS_FILE"

    iptables  -A "$FW_CHAIN" -j DROP
    ip6tables -A "$FW_CHAIN" -j DROP
}

fw_install() {
    need_root
    mkdir -p "$CONF_DIR"
    [ -f "$FW_PORTS_FILE" ] || : > "$FW_PORTS_FILE"
    local sshp; sshp=$(fw_detect_ssh_port)
    grep -qx "${sshp}/tcp" "$FW_PORTS_FILE" || echo "${sshp}/tcp" >> "$FW_PORTS_FILE"
    fw_ensure_chain
    [ -f "$FW_STATE_FILE" ] || echo off > "$FW_STATE_FILE"
    fw_apply_rules
    save_rules
    log "端口防火墙已安装 (当前关闭状态, 已自动放行SSH端口 $sshp/tcp 防止锁死)"
    log "用 'cnblock fw allow <端口>/tcp|udp' 添加放行, 'cnblock fw on' 开启"
}

fw_on() {
    need_root
    echo on > "$FW_STATE_FILE"
    fw_apply_rules
    save_rules
    log "端口防火墙已开启, 仅放行列表内端口 (其余全部丢弃)"
}

fw_off() {
    need_root
    echo off > "$FW_STATE_FILE"
    fw_apply_rules
    save_rules
    log "端口防火墙已关闭 (放行列表保留, 随时 on 秒开)"
}

fw_allow() {
    need_root
    local spec=${1:?用法: cnblock fw allow <端口>[/tcp|udp]}
    local port proto
    if [[ "$spec" == */* ]]; then port=${spec%/*}; proto=${spec#*/}; else port=$spec; proto=both; fi
    [ -f "$FW_PORTS_FILE" ] || : > "$FW_PORTS_FILE"
    if [ "$proto" = both ]; then
        grep -qx "${port}/tcp" "$FW_PORTS_FILE" || echo "${port}/tcp" >> "$FW_PORTS_FILE"
        grep -qx "${port}/udp" "$FW_PORTS_FILE" || echo "${port}/udp" >> "$FW_PORTS_FILE"
    else
        grep -qx "${port}/${proto}" "$FW_PORTS_FILE" || echo "${port}/${proto}" >> "$FW_PORTS_FILE"
    fi
    fw_apply_rules
    save_rules
    log "已放行端口 $spec"
}

fw_deny() {
    need_root
    local spec=${1:?用法: cnblock fw deny <端口>[/tcp|udp]}
    local port proto
    if [[ "$spec" == */* ]]; then
        port=${spec%/*}; proto=${spec#*/}
        sed -i "\#^${port}/${proto}\$#d" "$FW_PORTS_FILE"
    else
        port=$spec
        sed -i "\#^${port}/tcp\$#d;\#^${port}/udp\$#d" "$FW_PORTS_FILE"
    fi
    fw_apply_rules
    save_rules
    log "已移除端口 $spec"
}

fw_status() {
    local state="off"
    [ -f "$FW_STATE_FILE" ] && state=$(cat "$FW_STATE_FILE")
    echo "防火墙状态: $state"
    echo "放行端口列表:"
    cat "$FW_PORTS_FILE" 2>/dev/null || echo "(空)"
    echo "---- $FW_CHAIN 链规则 ----"
    iptables -L "$FW_CHAIN" -n --line-numbers 2>/dev/null || echo "(链不存在, 尚未 install)"
}

fw_uninstall() {
    need_root
    for ipt in iptables ip6tables; do
        $ipt -D INPUT -j "$FW_CHAIN" 2>/dev/null || true
        $ipt -F "$FW_CHAIN" 2>/dev/null || true
        $ipt -X "$FW_CHAIN" 2>/dev/null || true
    done
    rm -f "$FW_STATE_FILE" "$FW_PORTS_FILE"
    save_rules
    log "端口防火墙已卸载"
}

# ---------- fail2ban (新增, 独立于CN封锁功能) ----------

f2b_install() {
    need_root
    log "安装 fail2ban..."
    apt update -qq
    apt install -y fail2ban >/dev/null
    if [ ! -f "$F2B_JAIL_LOCAL" ]; then
        cat > "$F2B_JAIL_LOCAL" <<EOF
[DEFAULT]
bantime  = 1h
findtime = 10m
maxretry = 5
backend  = systemd

[sshd]
enabled = true
port    = $(fw_detect_ssh_port)
EOF
    fi
    systemctl enable fail2ban >/dev/null 2>&1
    systemctl restart fail2ban
    log "fail2ban 已安装并启动, 默认封禁时长 1h / 10分钟内错5次触发, sshd jail 已启用"
}

f2b_on() {
    need_root
    systemctl enable --now fail2ban
    log "fail2ban 已开启"
}

f2b_off() {
    need_root
    systemctl disable --now fail2ban
    log "fail2ban 已关闭"
}

f2b_bantime() {
    need_root
    local val=${1:?用法: cnblock f2b bantime <时长, 如 600 / 10m / 1h / 1d>}
    [ -f "$F2B_JAIL_LOCAL" ] || die "尚未安装, 先执行 cnblock f2b install"
    if grep -q '^bantime' "$F2B_JAIL_LOCAL"; then
        sed -i "s/^bantime.*/bantime  = $val/" "$F2B_JAIL_LOCAL"
    else
        sed -i "/^\[DEFAULT\]/a bantime  = $val" "$F2B_JAIL_LOCAL"
    fi
    systemctl restart fail2ban
    log "封禁时长已设置为 $val 并重启 fail2ban 生效"
}

f2b_banned() {
    command -v fail2ban-client >/dev/null || die "fail2ban 未安装"
    local jails
    jails=$(fail2ban-client status 2>/dev/null | grep "Jail list" | sed 's/.*://; s/,//g')
    if [ -z "$jails" ]; then echo "无活动 jail"; return; fi
    for j in $jails; do
        echo "== jail: $j =="
        fail2ban-client status "$j" 2>/dev/null | grep -E "Currently banned|Banned IP"
    done
}

f2b_status() {
    command -v fail2ban-client >/dev/null || die "fail2ban 未安装"
    echo "服务状态: $(systemctl is-active fail2ban 2>/dev/null)"
    fail2ban-client status 2>/dev/null
}

f2b_uninstall() {
    need_root
    systemctl disable --now fail2ban 2>/dev/null || true
    apt remove -y fail2ban >/dev/null 2>&1 || true
    rm -f "$F2B_JAIL_LOCAL"
    log "fail2ban 已卸载"
}

# ---------- install / update / restore / uninstall ----------

do_install() {
    need_root; acquire_lock
    mkdir -p "$CONF_DIR"
    install_deps
    write_default_domain_list
    setup_dnsmasq_base
    fetch_cn_ip_lists
    load_ipset_from_file "$IPSET4" inet "$IPV4_ZONE"
    load_ipset_from_file "$IPSET6" inet6 "$IPV6_ZONE"
    resolve_domains_to_ipset
    ensure_chain
    echo closed > "$STATE_FILE"
    save_rules

    ln -sf "$SELF_PATH" "$LINK_PATH"
    chmod +x "$SELF_PATH"

    cat > /etc/cron.d/cnblock-refresh <<EOF
0 * * * * root $LINK_PATH update >/var/log/cnblock-refresh.log 2>&1
EOF

    cat > /etc/systemd/system/cnblock-restore.service <<EOF
[Unit]
Description=Restore cnblock state on boot
After=network-pre.target dnsmasq.service
Before=network.target

[Service]
Type=oneshot
ExecStart=$LINK_PATH restore

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable cnblock-restore.service >/dev/null 2>&1

    log "安装完成, 当前为关闭状态。执行 'cnblock open' 开启封锁, 'cnblock test' 自检。"
    log "域名列表: $DOMAIN_FILE (改完跑 cnblock update, 若已开启需 open 重新加载 DNS 规则)"
}

do_update() {
    need_root; acquire_lock
    fetch_cn_ip_lists
    load_ipset_from_file "$IPSET4" inet "$IPV4_ZONE"
    load_ipset_from_file "$IPSET6" inet6 "$IPV6_ZONE"
    resolve_domains_to_ipset
    save_rules
    if [ -f "$STATE_FILE" ] && [ "$(cat "$STATE_FILE")" = open ]; then
        log "当前为开启状态, 重新应用域名规则(DNS黑洞+SNI)..."
        do_open
    fi
    log "刷新完成"
}

do_restore() {
    acquire_lock
    ensure_chain
    if [ -f "$STATE_FILE" ] && [ "$(cat "$STATE_FILE")" = open ]; then
        do_open
    else
        do_close
    fi
    # 端口防火墙状态一并恢复 (若从未 fw install 过则文件不存在, 直接跳过)
    if [ -f "$FW_STATE_FILE" ]; then
        fw_apply_rules
        save_rules
    fi
}

do_uninstall() {
    need_root; acquire_lock
    iptables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
    ip6tables -D OUTPUT -j "$CHAIN" 2>/dev/null || true
    iptables -D DOCKER-USER -j "$CHAIN" 2>/dev/null || true
    iptables -F "$CHAIN" 2>/dev/null || true
    ip6tables -F "$CHAIN" 2>/dev/null || true
    iptables -X "$CHAIN" 2>/dev/null || true
    ip6tables -X "$CHAIN" 2>/dev/null || true
    for s in "$IPSET4" "$IPSET6" "$DOMSET4" "$DOMSET6"; do
        ipset destroy "$s" 2>/dev/null || true
    done
    rm -f "$DNSMASQ_CONF" /etc/dnsmasq.d/00-cnblock-base.conf
    systemctl restart dnsmasq 2>/dev/null || true
    restore_resolver
    rm -f /etc/cron.d/cnblock-refresh
    systemctl disable --now cnblock-restore.service 2>/dev/null || true
    rm -f /etc/systemd/system/cnblock-restore.service
    rm -f "$LINK_PATH"
    save_rules
    log "已卸载, resolv.conf 已还原"
}

case "${1:-}" in
    install)   do_install ;;
    open)      need_root; acquire_lock; do_open ;;
    close)     need_root; acquire_lock; do_close ;;
    update)    do_update ;;
    status)    do_status ;;
    test)      do_test ;;
    restore)   do_restore ;;
    uninstall) do_uninstall ;;
    *)
        echo "用法: $0 {install|open|close|update|status|test|uninstall}"
        exit 1
        ;;
esac
