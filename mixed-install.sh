#!/usr/bin/env bash
# Mixed Proxy Manager — A standalone sing-box manager for Debian/Ubuntu VPS.
# Official, signed APT package acquisition; no third-party installer execution.
# This script never modifies the host firewall or an existing sing-box deployment.
set -uo pipefail
umask 077
VERSION='1.0.2'
APP='mixed-proxy'
ETC='/etc/mixed-proxy'
OPT='/opt/mixed-proxy'
CONF="$ETC/config.json"
CORE="$OPT/sing-box"
UNIT='/etc/systemd/system/mixed-proxy.service'
MANAGER='/usr/local/bin/mixed-proxy'
MARKER="$ETC/.managed-by-mixed-proxy"
SERVICE='mixed-proxy.service'
WORK=''
FETCH_DIR=''
TX=''
WAS_ACTIVE=0
TX_BACKUP=''
SELF="${BASH_SOURCE[0]}"

say() { printf '%s\n' "$*"; }
err() { printf '错误：%s\n' "$*" >&2; }
ask() { read -r -p "$1" "$2" </dev/tty; }
confirm() { local ans; ask "$1 [y/N]：" ans && [[ $ans == [yY] ]]; }
pause() { local unused; ask '按 Enter 返回菜单…' unused || true; }
exists() { [[ -e $1 || -L $1 ]]; }
managed() { [[ -f $MARKER && ! -L $MARKER ]] && [[ $(cat "$MARKER") == 'mixed-proxy-manager-v1' ]]; }
require_managed() { managed || { err '未检测到本脚本管理的安装，请先安装。'; return 1; }; }
active() { systemctl is-active --quiet "$SERVICE"; }

# Configuration generator: password is passed only in the child process environment,
# never as a command-line argument. Copyable credential URLs are shown only on request.
build_config() {
    local output=$1 proto=$2 port=$3 listen=$4 sources=$5 dns=$6 username=$7 password=$8 fixture=${9:-}
    MP_PASSWORD="$password" python3 - "$output" "$proto" "$port" "$listen" "$sources" "$dns" "$username" "$fixture" <<'PY'
import ipaddress, json, os, re, subprocess, sys
p, proto, port, listen, sources, dns, username, fixture = sys.argv[1:]
password = os.environ.pop('MP_PASSWORD')
try:
    if proto not in ('mixed', 'socks'):
        raise ValueError('未知代理协议')
    if not re.fullmatch(r'[0-9]{1,5}', port) or not 1024 <= int(port) <= 65535:
        raise ValueError('端口必须为 1024–65535 的整数')
    if listen not in ('127.0.0.1', '0.0.0.0', '::'):
        raise ValueError('不支持此监听地址')
    if dns not in ('prefer_ipv4', 'ipv4_only', 'prefer_ipv6', 'ipv6_only'):
        raise ValueError('未知 DNS 策略')
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', username):
        raise ValueError('用户名须为 1–64 位英文字母、数字、下划线、点或短横线')
    if not 12 <= len(password) <= 128 or any(not 32 <= ord(c) <= 126 for c in password):
        raise ValueError('密码须为 12–128 位可打印 ASCII 字符')
    acl = []
    if listen != '127.0.0.1':
        for raw in re.split(r'[,\s]+', sources.strip()):
            if not raw:
                continue
            net = ipaddress.ip_network(raw, strict=False)
            if net.prefixlen == 0 or (net.version == 4 and net.prefixlen < 8) or (net.version == 6 and net.prefixlen < 32):
                raise ValueError('来源网段过宽，请使用具体地址或较小网段')
            if listen == '0.0.0.0' and net.version != 4:
                raise ValueError('IPv4 监听须填写 IPv4 来源')
            # Loopback is appended separately for the on-server diagnostic.
            if net.is_loopback:
                raise ValueError('公网模式须填写非回环的实际授权来源')
            acl.append(str(net))
        if sources.strip() and not acl:
            raise ValueError('授权来源格式无效，请填写有效 IP/CIDR 或留空')
        if acl:
            acl = list(dict.fromkeys(acl + ['127.0.0.1/32', '::1/128']))
    rules = []
    if acl:
        rules.append({'source_ip_cidr': acl, 'invert': True, 'action': 'reject'})
    rules.append({'network': 'udp', 'action': 'reject'})
    # Resolve before evaluating IP restrictions; includes metadata/link-local and
    # this machine's current addresses. This is defense in depth, not a firewall.
    rules.append({'action': 'resolve', 'server': 'local', 'strategy': dns})
    blocked = ['0.0.0.0/8', '100.64.0.0/10', '169.254.0.0/16', '224.0.0.0/4', '240.0.0.0/4',
               '::/128', '::1/128', 'fc00::/7', 'fe80::/10', 'ff00::/8']
    if fixture:
        with open(fixture) as f:
            interfaces = json.load(f)
    else:
        interfaces = json.loads(subprocess.check_output(['ip', '-j', 'addr', 'show'], text=True))
    for iface in interfaces:
        for address in iface.get('addr_info', []):
            if address.get('local'):
                ip = ipaddress.ip_address(address['local'])
                blocked.append(str(ipaddress.ip_network(ip)))
    rules.append({'ip_is_private': True, 'ip_cidr': list(dict.fromkeys(blocked)), 'action': 'reject'})
    cfg = {
        'log': {'level': 'warn', 'timestamp': True},
        'dns': {'servers': [{'type': 'local', 'tag': 'local'}], 'strategy': dns},
        'inbounds': [{'type': proto, 'tag': 'proxy-in', 'listen': listen,
                      'listen_port': int(port), 'users': [{'username': username, 'password': password}]}],
        'outbounds': [{'type': 'direct', 'tag': 'direct'}],
        'route': {'default_domain_resolver': 'local', 'rules': rules, 'final': 'direct'}
    }
    with open(p, 'w', encoding='utf-8') as f:
        json.dump(cfg, f, indent=2, ensure_ascii=False)
        f.write('\n')
    os.chmod(p, 0o600)
except (ValueError, OSError, subprocess.SubprocessError) as ex:
    print('配置生成失败：' + str(ex), file=sys.stderr)
    sys.exit(1)
PY
}

# Load exactly the managed, single-inbound configuration format.
load_config() {
    local result
    result=$(python3 - "$CONF" <<'PY'
import json, sys
with open(sys.argv[1]) as f:
    c = json.load(f)
i, = c['inbounds']; u, = i['users']
assert i['tag'] == 'proxy-in' and i['type'] in ('mixed', 'socks')
acl = []
for r in c['route']['rules']:
    if r.get('source_ip_cidr') and r.get('invert'):
        acl = [x for x in r['source_ip_cidr'] if x not in ('127.0.0.1/32', '::1/128')]
        break
for x in (i['type'], str(i['listen_port']), i['listen'], ','.join(acl), c['dns']['strategy'], u['username'], u['password']):
    if '\n' in x or '\r' in x:
        raise ValueError('Unexpected multiline setting')
    print(x)
PY
    ) || { err '配置无法读取，请检查文件或恢复备份。'; return 1; }
    mapfile -t CFG <<< "$result"
    [[ ${#CFG[@]} == 7 ]] || { err '配置结构不正确。'; return 1; }
    P_PROTO=${CFG[0]}; P_PORT=${CFG[1]}; P_LISTEN=${CFG[2]}; P_SOURCES=${CFG[3]}
    P_DNS=${CFG[4]}; P_USER=${CFG[5]}; P_PASS=${CFG[6]}
    unset CFG result
}

port_free() {
    local p=$1 out
    [[ $p =~ ^[0-9]{1,5}$ ]] && (( 10#$p >= 1024 && 10#$p <= 65535 )) || { err '端口范围：1024–65535。'; return 1; }
    out=$(ss -H -lntu "sport = :$((10#$p))") || return 1
    [[ -z $out ]] || { err "端口 $p 已被占用："; say "$out"; return 1; }
}

choose_protocol() {
    local choice
    say '1. Mixed（推荐，SOCKS5 + HTTP）'
    say '2. SOCKS（用于 SOCKS5 客户端，不提供 HTTP）'
    ask '选择协议 [1]：' choice || return 1
    case ${choice:-1} in 1) P_PROTO=mixed;; 2) P_PROTO=socks;; *) err '无效选项。'; return 1;; esac
}
choose_access() {
    local choice
    say '1. 全部 IPv4 监听 0.0.0.0（默认，不限制来源 IP，必须认证）'
    say '2. 本机回环 127.0.0.1（适合 SSH 隧道）'
    say '3. IPv4 外部监听 + 来源 IP 白名单'
    say '4. IPv6 外部监听 ::（来源限制可选；双栈行为取决于系统）'
    ask '接入方式 [1]：' choice || return 1
    case ${choice:-1} in
        1) P_LISTEN=0.0.0.0; P_SOURCES='';;
        2) P_LISTEN=127.0.0.1; P_SOURCES=''; return 0;;
        3) P_LISTEN=0.0.0.0;;
        4) P_LISTEN=::;;
        *) err '无效选项。'; return 1;;
    esac
    if [[ ${choice:-1} != 1 ]]; then
        say '提示：填写客户端的出口 IP，而非 VPS 的 IP；多个 IP/CIDR 用逗号分隔。'
        ask '授权来源 IP/CIDR（IPv6 模式可留空）：' P_SOURCES || return 1
        if [[ $choice == 3 && -z ${P_SOURCES//[[:space:],]/} ]]; then
            err '白名单模式必须填写有效来源；不限制来源请选择模式 1。'; return 1
        fi
    fi
    if [[ -z $P_SOURCES ]]; then
        say '注意：本服务不限制客户端来源 IP，公网可达时任何来源都可尝试认证。'
    else
        say '来源白名单在代理路由层执行，不能阻止 TCP 握手。'
    fi
    say '普通 SOCKS5/HTTP 没有传输加密，请使用强随机密码；有条件时使用外围防火墙或 SSH/VPN 隧道。'
    say '脚本不会自动修改防火墙。'
}

choose_dns() {
    local choice
    say '1. DNS 优先 IPv4（默认）'
    say '2. 仅 IPv4 DNS 解析'
    say '3. 优先 IPv6'
    say '4. 仅 IPv6 DNS 解析'
    ask 'DNS 地址策略 [1]：' choice || return 1
    case ${choice:-1} in 1) P_DNS=prefer_ipv4;; 2) P_DNS=ipv4_only;; 3) P_DNS=prefer_ipv6;; 4) P_DNS=ipv6_only;; *) err '无效选项。'; return 1;; esac
}
choose_credentials() {
    local user pass again
    ask '用户名 [proxyuser]：' user || return 1
    P_USER=${user:-proxyuser}
    say '密码要求 12–128 位可打印 ASCII；留空自动生成 24 位随机十六进制密码。'
    read -r -s -p '密码（不回显）：' pass </dev/tty || return 1
    echo
    if [[ -z $pass ]]; then
        P_PASS=$(python3 -c 'import secrets; print(secrets.token_hex(12))') || return 1
        say '已生成随机密码；通过菜单「查看连接信息」可显示。'
    else
        read -r -s -p '再次输入密码：' again </dev/tty || return 1
        echo
        [[ $pass == "$again" ]] || { err '两次密码不一致。'; return 1; }
        P_PASS=$pass
    fi
}

preflight() {
    [[ $EUID == 0 ]] || { err '请使用 root，或 sudo bash mixed-install.sh。'; return 1; }
    [[ -r /etc/os-release ]] || { err '无法识别系统。'; return 1; }
    # shellcheck disable=SC1091
    . /etc/os-release
    case ${ID:-} in
        debian) [[ ${VERSION_ID%%.*} =~ ^[0-9]+$ ]] && (( ${VERSION_ID%%.*} >= 11 )) || { err '要求 Debian 11+。'; return 1; };;
        ubuntu) [[ ${VERSION_ID%%.*} =~ ^[0-9]+$ ]] && (( ${VERSION_ID%%.*} >= 22 )) || { err '要求 Ubuntu 22.04+。'; return 1; };;
        *) err '本版本仅支持 Debian（11+）和 Ubuntu（22.04+）。'; return 1;;
    esac
    [[ $(ps -p 1 -o comm=) == systemd ]] || { err '必须使用 systemd 作为 PID 1。'; return 1; }
    case $(dpkg --print-architecture) in amd64|arm64) ;; *) err '仅支持 amd64 / arm64。'; return 1;; esac
    command -v flock >/dev/null && command -v systemctl >/dev/null && command -v apt-get >/dev/null && command -v dpkg-deb >/dev/null || { err '缺少系统管理基础工具。'; return 1; }
    [[ -t 0 || -r /dev/tty ]] || { err '请在交互式 SSH 终端运行。'; return 1; }
    [[ -f $SELF ]] || { err '请先把脚本下载到普通文件再使用 bash 执行，不要通过管道执行。'; return 1; }
}
ensure_dependencies() {
    local missing=() cmd
    for cmd in curl python3 ip ss; do
        if ! command -v "$cmd" >/dev/null; then
            case $cmd in ip|ss) [[ " ${missing[*]} " == *' iproute2 '* ]] || missing+=(iproute2);; *) missing+=("$cmd");; esac
        fi
    done
    [[ -s /etc/ssl/certs/ca-certificates.crt ]] || missing+=(ca-certificates)
    if ((${#missing[@]})); then
        say "将安装必要依赖：${missing[*]}"
        confirm '继续安装依赖？' || return 1
        apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${missing[@]}" || return 1
    fi
}

# Download a stable sing-box .deb via ONLY the official signed APT repository.
# Extract the packaged executable rather than installing the .deb: this prevents
# the vendor unit/default config from being registered or overwriting other state.
fetch_core() {
    local archive arch pkg
    cleanup_fetch
    FETCH_DIR=$(mktemp -d /tmp/mixed-proxy-apt.XXXXXXXX) || return 1
    chmod 755 "$FETCH_DIR" || return 1
    mkdir -p "$FETCH_DIR/lists/partial" "$FETCH_DIR/archives/partial" "$FETCH_DIR/download" "$FETCH_DIR/extract" || return 1
    say '正在从 sing-box 官方签名仓库获取稳定版内核…'
    curl -q -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 60 --retry 2 \
        https://sing-box.app/gpg.key -o "$FETCH_DIR/sagernet.asc" || return 1
    chmod 644 "$FETCH_DIR/sagernet.asc" || return 1
    cat > "$FETCH_DIR/sagernet.sources" <<EOF
Types: deb
URIs: https://deb.sagernet.org/
Suites: *
Components: *
Enabled: yes
Signed-By: $FETCH_DIR/sagernet.asc
EOF
    chmod 644 "$FETCH_DIR/sagernet.sources" || return 1
    local opts=( -o "Dir::Etc::sourcelist=$FETCH_DIR/sagernet.sources" -o 'Dir::Etc::sourceparts=-'
                 -o "Dir::State::lists=$FETCH_DIR/lists" -o "Dir::Cache::archives=$FETCH_DIR/archives"
                 -o 'Dir::Cache::pkgcache=' -o 'Dir::Cache::srcpkgcache=' -o 'Acquire::Retries=2' )
    apt-get "${opts[@]}" -o 'APT::Update::Error-Mode=any' update || return 1
    (cd "$FETCH_DIR/download" && apt-get "${opts[@]}" download sing-box) || return 1
    local packages=("$FETCH_DIR"/download/sing-box_*.deb)
    [[ ${#packages[@]} == 1 && -f ${packages[0]} ]] || { err '未获取到唯一 sing-box 软件包。'; return 1; }
    archive=${packages[0]}
    pkg=$(dpkg-deb -f "$archive" Package) || return 1
    arch=$(dpkg-deb -f "$archive" Architecture) || return 1
    [[ $pkg == sing-box && $arch == "$(dpkg --print-architecture)" ]] || { err '软件包名称或架构不匹配。'; return 1; }
    dpkg-deb -x "$archive" "$FETCH_DIR/extract" || return 1
    [[ -f $FETCH_DIR/extract/usr/bin/sing-box && ! -L $FETCH_DIR/extract/usr/bin/sing-box ]] || { err '官方软件包内核路径发生变化。'; return 1; }
    install -m 0755 "$FETCH_DIR/extract/usr/bin/sing-box" "$WORK/core.new" || return 1
    "$WORK/core.new" version || return 1
    cleanup_fetch
}
cleanup_fetch() {
    if [[ $FETCH_DIR == /tmp/mixed-proxy-apt.* && -d $FETCH_DIR ]]; then rm -rf -- "$FETCH_DIR"; fi
    FETCH_DIR=''
}

write_unit() {
    # systemd >= 247 (Debian 11+/Ubuntu 22.04+) supports LoadCredential and %d.
    cat > "$1" <<'UNIT'
[Unit]
Description=Standalone sing-box Mixed/SOCKS Proxy
Wants=network-online.target
After=network-online.target nss-lookup.target

[Service]
Type=simple
DynamicUser=yes
LoadCredential=config.json:/etc/mixed-proxy/config.json
ExecStartPre=/opt/mixed-proxy/sing-box check -c %d/config.json
ExecStart=/opt/mixed-proxy/sing-box run -c %d/config.json
Restart=on-failure
RestartSec=3
TimeoutStopSec=15
LimitNOFILE=65535
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectHome=yes
ProtectSystem=strict
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK

[Install]
WantedBy=multi-user.target
UNIT
}

healthy() {
    local port=$1 pid output n
    for ((n=0; n<10; n++)); do
        if active; then
            pid=$(systemctl show "$SERVICE" -p MainPID --value) || return 1
            output=$(ss -H -lntp "sport = :$port") || return 1
            if [[ $pid =~ ^[1-9][0-9]*$ && $output == *"pid=$pid,"* ]]; then return 0; fi
        fi
        sleep 1
    done
    err '服务未能稳定监听指定端口。'
    journalctl -u "$SERVICE" -n 20 --no-pager >&2 || true
    return 1
}

rollback() {
    local kind=$TX backup=$TX_BACKUP
    TX=''
    case $kind in
        install)
            say '安装中断，正在清理本次新增的资源…'
            systemctl disable --now "$SERVICE" >/dev/null 2>&1 || true
            rm -f -- "$UNIT" "$MANAGER" "$MARKER" "$CONF" "$CORE"
            rmdir -- "$ETC" "$OPT" 2>/dev/null || true
            systemctl daemon-reload || true
            ;;
        config|core)
            say '操作失败，尝试恢复上一版本…'
            if [[ $kind == config ]]; then
                if ! install -m 0600 "$backup" "$ETC/.rollback.tmp" || ! mv -f "$ETC/.rollback.tmp" "$CONF"; then
                    err "恢复配置失败，备份：$backup"; systemctl stop "$SERVICE" || true; return 1
                fi
            else
                if ! install -m 0755 "$backup" "$OPT/.rollback.tmp" || ! mv -f "$OPT/.rollback.tmp" "$CORE"; then
                    err "恢复内核失败，备份：$backup"; systemctl stop "$SERVICE" || true; return 1
                fi
            fi
            if ((WAS_ACTIVE)); then
                if ! systemctl restart "$SERVICE" || ! load_config || ! healthy "$P_PORT"; then
                    err "回滚后服务未恢复，请检查日志和备份：$backup"; return 1
                fi
            fi
            say '已恢复上一版本。'
            ;;
    esac
}
cleanup() {
    local rc=$?
    trap - EXIT
    [[ -z $TX ]] || rollback || true
    cleanup_fetch
    if [[ $WORK == /tmp/mixed-proxy-work.* && -d $WORK ]]; then rm -rf -- "$WORK"; fi
    exit "$rc"
}

install_proxy() {
    local item choice state pkg_state
    if managed; then err '已经安装，请使用修改或更新菜单。'; return 1; fi
    for item in "$ETC" "$OPT" "$UNIT" "$MANAGER" /etc/s-box /etc/sing-box /usr/bin/sing-box /usr/local/bin/sing-box; do
        if exists "$item"; then err "检测到已有路径 $item，拒绝覆盖。"; return 1; fi
    done
    if command -v sing-box >/dev/null; then err '检测到已有 sing-box，拒绝接管。'; return 1; fi
    for item in sing-box.service "$SERVICE"; do
        state=$(systemctl show "$item" -p LoadState --value 2>/dev/null) || true
        [[ $state == 'not-found' ]] || { err "检测到已有服务或无法确认状态：$item ($state)。"; return 1; }
    done
    for item in sing-box sing-box-testing sing-box-beta; do
        pkg_state=$(dpkg-query -W -f='${db:Status-Abbrev}' "$item" 2>/dev/null) || true
        [[ $pkg_state != ii* ]] || { err "检测到已安装软件包 $item，拒绝接管。"; return 1; }
    done
    ensure_dependencies || return 1
    choose_protocol || return 1
    ask '代理端口 [21080]：' choice || return 1
    P_PORT=${choice:-21080}
    port_free "$P_PORT" || return 1
    P_PORT=$((10#$P_PORT))
    choose_access || return 1
    choose_dns || return 1
    choose_credentials || return 1
    build_config "$WORK/config.new" "$P_PROTO" "$P_PORT" "$P_LISTEN" "$P_SOURCES" "$P_DNS" "$P_USER" "$P_PASS" || return 1
    say "即将安装：$P_PROTO | $P_LISTEN:$P_PORT | DNS: $P_DNS"
    if [[ $P_LISTEN != 127.0.0.1 && -z $P_SOURCES ]]; then
        say '来源限制：无 IP 白名单（用户名密码认证仍启用）'
    fi
    confirm '确认安装独立代理？' || return 1
    fetch_core || { err '官方内核下载失败。未创建代理服务。'; cleanup_fetch; return 1; }
    "$WORK/core.new" check -c "$WORK/config.new" || { err '配置与当前官方稳定版不兼容。'; return 1; }
    port_free "$P_PORT" || return 1
    # Recheck paths immediately before creating the transaction.
    for item in "$ETC" "$OPT" "$UNIT" "$MANAGER"; do exists "$item" && { err "路径已存在：$item"; return 1; }; done
    TX=install
    if ! mkdir -m 0700 "$ETC" || ! mkdir -m 0755 "$OPT" ||
       ! install -m 0600 "$WORK/config.new" "$CONF" || ! install -m 0755 "$WORK/core.new" "$CORE" ||
       ! write_unit "$UNIT" || ! chmod 644 "$UNIT" || ! install -m 0755 "$SELF" "$MANAGER" ||
       ! printf '%s\n' 'mixed-proxy-manager-v1' > "$MARKER" || ! systemctl daemon-reload ||
       ! systemctl enable --now "$SERVICE" || ! healthy "$P_PORT"; then
        rollback; return 1
    fi
    TX=''
    say '安装成功：服务已启动，并设置开机自启。'
    say '请使用菜单 8 进行本机连通性验收。'
    say '以后在 VPS 输入 mixed-proxy 打开中文管理菜单。'
    show_info
    unset P_PASS
}

apply_config() {
    local old_port=$1 port=$P_PORT
    # The candidate stays outside the live configuration directory until validated.
    build_config "$WORK/config.new" "$P_PROTO" "$P_PORT" "$P_LISTEN" "$P_SOURCES" "$P_DNS" "$P_USER" "$P_PASS" || return 1
    "$CORE" check -c "$WORK/config.new" || return 1
    if [[ $port != "$old_port" ]]; then port_free "$port" || return 1; fi
    WAS_ACTIVE=0; active && WAS_ACTIVE=1
    TX_BACKUP=$(mktemp "$ETC/config.backup.XXXXXXXX") || return 1
    cp -p "$CONF" "$TX_BACKUP" || return 1
    TX=config
    if ! install -m 0600 "$WORK/config.new" "$ETC/.config.tmp" || ! mv -f "$ETC/.config.tmp" "$CONF"; then
        rollback; return 1
    fi
    if ((WAS_ACTIVE)); then
        if ! systemctl restart "$SERVICE" || ! healthy "$port"; then rollback; return 1; fi
    else
        say '服务此前未运行，保留停止状态。'
    fi
    TX=''
    # Keep just the last known-good private config backup.
    if mv -f "$TX_BACKUP" "$ETC/config.json.bak"; then say "配置已保存。备份：$ETC/config.json.bak"; else say "配置已保存。备份：$TX_BACKUP"; fi
    unset P_PASS
}

edit_proxy() {
    local choice old_port x
    require_managed && load_config || return 1
    old_port=$P_PORT
    say '1. 修改用户名和密码'
    say '2. 修改端口'
    say '3. 修改监听地址与授权来源'
    say '4. 切换 Mixed / SOCKS5'
    say '5. 修改 DNS 地址策略'
    say '0. 返回'
    ask '请选择：' choice || return 1
    case $choice in
        1) choose_credentials || return 1;;
        2) ask "新端口 [$P_PORT]：" x || return 1; P_PORT=${x:-$P_PORT}; [[ $P_PORT =~ ^[0-9]{1,5}$ ]] || { err '无效端口。'; return 1; }; P_PORT=$((10#$P_PORT));;
        3) choose_access || return 1;;
        4) choose_protocol || return 1;;
        5) choose_dns || return 1;;
        0) return 0;;
        *) err '无效选项。'; return 1;;
    esac
    confirm '校验配置并应用修改？' || return 1
    apply_config "$old_port"
}

# Normalize a copyable address without accepting URL/path/userinfo injection.
# Public auto-detection accepts only a globally routable IP of the listener family.
normalize_copy_host() {
    python3 - "$1" "$2" "${3:-manual}" <<'PYHOST'
import ipaddress, re, sys
raw, listen, mode = sys.argv[1:]
raw = raw.strip()
if raw.startswith('[') and raw.endswith(']'):
    raw = raw[1:-1]
if not raw or '%' in raw:
    sys.exit(1)
try:
    addr = ipaddress.ip_address(raw)
except ValueError:
    if mode == 'public' or not raw or len(raw) > 253 or raw.endswith('..'):
        sys.exit(1)
    if not all(re.fullmatch(r'[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?', label)
               for label in raw.rstrip('.').split('.')):
        sys.exit(1)
    # Disallow malformed dotted IPv4 literals masquerading as hostnames.
    if all(ch in '0123456789.' for ch in raw):
        sys.exit(1)
    print(raw.lower())
else:
    if addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        sys.exit(1)
    if listen == '0.0.0.0' and addr.version != 4:
        sys.exit(1)
    if listen == '::' and addr.version != 6:
        sys.exit(1)
    if mode == 'public' and (not addr.is_global or addr.is_reserved):
        sys.exit(1)
    print(str(addr))
PYHOST
}

# Query the server's direct outbound address, never send proxy credentials.
# Egress IP may differ from the externally reachable inbound IP on NAT/VPN VPS.
detect_copy_host() {
    local listen=$1 result family
    if [[ $listen == 127.0.0.1 ]]; then printf '%s\n' '127.0.0.1'; return 0; fi
    case $listen in 0.0.0.0) family=-4;; ::) family=-6;; *) return 1;; esac
    result=$(curl -q "$family" --noproxy '*' --proto '=https' --fail --silent \
        --connect-timeout 3 --max-time 6 --max-filesize 256 https://api64.ipify.org 2>/dev/null) || return 1
    normalize_copy_host "$result" "$listen" public
}

# Print one address per line. Userinfo is percent-encoded for URI syntax;
# the raw colon-delimited format is omitted when credentials are ambiguous.
format_proxy_lines() {
    local host=$1 proto=$2 port=$3 reveal=$4 username='' password=''
    if [[ $reveal == yes ]]; then username=$P_USER; password=$P_PASS; fi
    MP_COPY_USER="$username" MP_COPY_PASS="$password" python3 - "$host" "$proto" "$port" "$reveal" <<'PYLINES'
import ipaddress, os, sys
from urllib.parse import quote
host, proto, port, reveal = sys.argv[1:]
try:
    if ipaddress.ip_address(host).version == 6:
        host = '[' + host + ']'
except ValueError:
    pass
endpoint = host + ':' + port
schemes = ['socks5', 'http'] if proto == 'mixed' else ['socks5']
if reveal != 'yes':
    print(endpoint)
    for scheme in schemes:
        print(scheme + '://' + endpoint)
else:
    username = os.environ.pop('MP_COPY_USER')
    password = os.environ.pop('MP_COPY_PASS')
    if ':' not in username + password and not any(c.isspace() for c in username + password):
        print(endpoint + ':' + username + ':' + password)
    else:
        print('账号或密码包含冒号/空白，跳过可能无法解析的冒号分隔格式，请使用下方 URL 或单独填写凭据。')
    userinfo = quote(username, safe='') + ':' + quote(password, safe='')
    for scheme in schemes:
        print(scheme + '://' + userinfo + '@' + endpoint)
PYLINES
}

show_info() {
    require_managed && load_config || return 1
    local status='未运行' host='' detected='' entered=''
    active && status='运行中'
    say '========== 代理连接信息 =========='
    say "服务状态：$status"
    say "协议：$P_PROTO"
    say "监听：$P_LISTEN"
    say "端口：$P_PORT"
    say "用户名：$P_USER"
    say '密码：********（可选择显示）'
    if [[ $P_LISTEN == 127.0.0.1 ]]; then
        say '授权来源：仅本机'
    elif [[ -n $P_SOURCES ]]; then
        say "授权来源：$P_SOURCES"
    else
        say '授权来源：不限制 IP（必须通过用户名密码认证）'
    fi
    say "DNS 策略：$P_DNS"
    say '出站：Direct（VPS 本机网络）'
    say 'UDP：本配置拒绝代理 UDP 流量'
    if [[ $P_LISTEN == 127.0.0.1 ]]; then
        say '远程使用：请通过 SSH 端口转发，再连接客户端的本机端口。'
        say "示例：ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:$P_PORT:127.0.0.1:$P_PORT USER@VPS_IP"
    else
        say '外部地址请填写 VPS 实际可达的公网 IP 或域名，而非通配监听地址。'
        say '若外围安全组放行，客户端可连接此 TCP 端口；建议尽可能限制来源并使用加密隧道。'
    fi
    if [[ $P_LISTEN == 127.0.0.1 ]]; then
        host='127.0.0.1'
    else
        say '正在检测 VPS 公网出口 IP（仅用于生成连接地址）…'
        if detected=$(detect_copy_host "$P_LISTEN"); then
            say "检测到公网出口 IP：$detected（NAT / 中转机器的入站地址可能不同）"
            if ask "连接地址 [$detected]（回车使用检测值，可填写实际 IP/域名）：" entered; then
                entered=${entered:-$detected}
            else
                entered=''
            fi
        else
            say '未能自动检测到同协议族的公网出口 IP，请手动输入实际可达 IP 或域名。'
            ask '连接地址（留空跳过地址输出）：' entered || entered=''
        fi
        if [[ -n $entered ]]; then
            host=$(normalize_copy_host "$entered" "$P_LISTEN") || { err '连接地址格式无效或与监听协议族不一致；可重新打开菜单 3。'; host=''; }
        fi
    fi
    if [[ -n $host ]]; then
        say '========== 可复制连接地址（不含凭据） =========='
        format_proxy_lines "$host" "$P_PROTO" "$P_PORT" no || err '地址格式生成失败。'
    fi
    if confirm '是否显示密码及带认证的可复制地址？（勿截图或共享）'; then
        printf '密码：%s\n' "$P_PASS"
        if [[ -n $host ]]; then
            say '========== 可复制连接地址（含敏感凭据） =========='
            format_proxy_lines "$host" "$P_PROTO" "$P_PORT" yes || err '认证地址格式生成失败。'
        fi
    fi
    unset P_PASS
}

status_proxy() {
    require_managed || return 1
    "$CORE" version || true
    systemctl status "$SERVICE" --no-pager -l || true
    if load_config; then ss -lntp "sport = :$P_PORT"; unset P_PASS; fi
    systemctl show "$SERVICE" -p MainPID -p MemoryCurrent -p UnitFileState --no-pager || true
}

# Run curl with credentials fed through stdin, never as curl process arguments.
proxy_curl() {
    local proto=$1 url=$2 target=$3
    MP_USER="$P_USER" MP_PASS="$P_PASS" python3 -c 'import json,os; print("proxy-user = " + json.dumps(os.environ["MP_USER"] + ":" + os.environ["MP_PASS"]))' | \
        curl -q --config - --noproxy '' --fail --silent --show-error --connect-timeout 8 --max-time 20 \
        --proxy "${proto}://${target}:${P_PORT}" "$url"
}
test_proxy() {
    require_managed && load_config || return 1
    active || { err '服务未运行。'; return 1; }
    local target=127.0.0.1 result rc=0
    [[ $P_LISTEN != :: ]] || target='[::1]'
    say '===== SOCKS5 ====='
    if result=$(proxy_curl socks5h https://api64.ipify.org "$target"); then say "出口 IP：$result"; else err 'SOCKS5 测试失败。'; rc=1; fi
    if [[ $P_PROTO == mixed ]]; then
        say '===== HTTP CONNECT ====='
        if result=$(proxy_curl http https://api64.ipify.org "$target"); then say "出口 IP：$result"; else err 'HTTP 测试失败。'; rc=1; fi
    fi
    say '===== 无凭据测试 ====='
    if curl -q --noproxy '' -fsS --connect-timeout 5 --max-time 10 --proxy "socks5h://$target:$P_PORT" https://api64.ipify.org >/dev/null 2>&1; then
        err '无认证请求异常成功，请立即停止服务并检查配置！'; rc=1
    else say '无凭据请求未通过（与预期一致；若正向失败，不能单独证明认证有效）。'; fi
    unset P_PASS
    say '注意：本机测试不代表外部可达，请另行验收客户端及外围防火墙。'
    return "$rc"
}

update_core() {
    require_managed && load_config || return 1
    local previous newver
    previous=$("$CORE" version | head -n1) || return 1
    say "当前版本：$previous"
    confirm '检查官方稳定版并更新？运行中的代理会短暂重启。' || return 1
    fetch_core || { cleanup_fetch; return 1; }
    newver=$("$WORK/core.new" version | head -n1) || return 1
    if cmp -s "$WORK/core.new" "$CORE"; then say '内核文件已是官方当前版本。'; return 0; fi
    # Avoid unintended downgrades of the version number.
    local old_v new_v
    old_v=${previous##* }; new_v=${newver##* }
    if dpkg --compare-versions "$new_v" lt "$old_v"; then err "仓库版本 $new_v 低于当前版本 $old_v，已拒绝降级。"; return 1; fi
    say "候选版本：$newver"
    "$WORK/core.new" check -c "$CONF" || { err '候选内核与现有配置不兼容，未修改。'; return 1; }
    WAS_ACTIVE=0; active && WAS_ACTIVE=1
    TX_BACKUP=$(mktemp "$OPT/sing-box.backup.XXXXXXXX") || return 1
    cp -p "$CORE" "$TX_BACKUP" || return 1
    TX=core
    if ! install -m 0755 "$WORK/core.new" "$OPT/.core.tmp" || ! mv -f "$OPT/.core.tmp" "$CORE"; then rollback; return 1; fi
    if ((WAS_ACTIVE)); then
        if ! systemctl restart "$SERVICE" || ! healthy "$P_PORT"; then rollback; return 1; fi
    fi
    TX=''
    if mv -f "$TX_BACKUP" "$OPT/sing-box.bak"; then say "更新完成：$newver；旧内核：$OPT/sing-box.bak"; else say "更新完成，旧内核：$TX_BACKUP"; fi
    unset P_PASS
    say '建议重新运行连通性测试。'
}

restore_config() {
    require_managed || return 1
    [[ -f $ETC/config.json.bak ]] || { err '没有配置备份。'; return 1; }
    load_config || return 1
    local before=$P_PORT prev_active=0 prev_port
    prev_port=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["inbounds"][0]["listen_port"])' "$ETC/config.json.bak") || return 1
    "$CORE" check -c "$ETC/config.json.bak" || return 1
    [[ $prev_port == "$before" ]] || port_free "$prev_port" || return 1
    say '恢复备份可能恢复旧账号、监听地址及来源规则，请先确认访问限制。'
    confirm '恢复上一份配置？' || return 1
    active && prev_active=1
    WAS_ACTIVE=$prev_active
    TX_BACKUP=$(mktemp "$ETC/config.backup.XXXXXXXX") || return 1
    cp -p "$CONF" "$TX_BACKUP" || return 1
    TX=config
    if ! install -m 0600 "$ETC/config.json.bak" "$ETC/.config.tmp" || ! mv -f "$ETC/.config.tmp" "$CONF"; then rollback; return 1; fi
    if ((prev_active)); then
        if ! systemctl restart "$SERVICE" || ! healthy "$prev_port"; then rollback; return 1; fi
    fi
    TX=''
    if ! mv -f "$TX_BACKUP" "$ETC/config.json.bak"; then say "旧配置保存于：$TX_BACKUP"; fi
    say '已恢复备份；上一份当前配置仍已保留。'
    unset P_PASS
}

uninstall_proxy() {
    require_managed || return 1
    local yn
    say '将停止并删除本脚本管理的服务、内核、管理命令及配置。不会删除其他代理或软件包。'
    say '配置含密码，如需长期保留，请先自行备份。卸载不会修改外围安全组。'
    ask '输入 UNINSTALL 确认删除：' yn || return 1
    [[ $yn == UNINSTALL ]] || { say '已取消。'; return 1; }
    # Verify owned directory roots before changing or deleting any resources.
    [[ -d $ETC && ! -L $ETC && -d $OPT && ! -L $OPT ]] || { err '目录结构异常，请人工清理。'; return 1; }
    systemctl disable --now "$SERVICE" || { err '无法停止/禁用服务，取消删除。'; return 1; }
    if active; then err '服务仍在运行，取消删除。'; return 1; fi
    rm -f -- "$UNIT" "$MANAGER" || return 1
    rm -rf -- "$ETC" "$OPT" || return 1
    systemctl daemon-reload || return 1
    systemctl reset-failed "$SERVICE" 2>/dev/null || true
    say '独立代理已卸载；如设置过外围安全组规则，请手动删除对应规则。'
    say '依赖包未删除，以免影响系统其他程序。'
    exit 0
}

self_test() {
    command -v python3 >/dev/null || { err '自检需要 python3。'; return 1; }
    local d
    d=$(mktemp -d) || return 1
    (
        trap 'rm -rf -- "$d"' EXIT
        printf '%s\n' '[{"addr_info":[{"local":"127.0.0.1"},{"local":"192.0.2.100"}]}]' > "$d/interfaces.json"
        build_config "$d/local" mixed 21080 127.0.0.1 '' prefer_ipv4 testuser 'example-12!!' "$d/interfaces.json" || exit 1
        build_config "$d/public" socks 21081 0.0.0.0 '203.0.113.12,198.51.100.4/32' ipv4_only testuser 'quote"back\slash12' "$d/interfaces.json" || exit 1
        build_config "$d/ipv6" mixed 21082 :: '2001:db8::1' ipv6_only testuser 'example-12!!' "$d/interfaces.json" || exit 1
        build_config "$d/default" mixed 21080 0.0.0.0 '' prefer_ipv4 testuser 'example-12!!' "$d/interfaces.json" || exit 1
        build_config "$d/ipv6-all" socks 21080 :: '' ipv6_only testuser 'example-12!!' "$d/interfaces.json" || exit 1
        python3 - "$d" <<'PY' || exit 1
import json, pathlib, stat, sys
p=pathlib.Path(sys.argv[1]); a,b,c,d,e=[json.loads((p/x).read_text()) for x in ('local','public','ipv6','default','ipv6-all')]
assert a['inbounds'][0]['listen']=='127.0.0.1'
assert a['inbounds'][0]['type']=='mixed'
assert b['inbounds'][0]['type']=='socks'
assert b['inbounds'][0]['users'][0]['password']=='quote"back\\slash12'
assert b['route']['rules'][0]['source_ip_cidr']==['203.0.113.12/32','198.51.100.4/32','127.0.0.1/32','::1/128']
assert c['route']['rules'][0]['source_ip_cidr'][0]=='2001:db8::1/128'
assert c['dns']['strategy']=='ipv6_only'
assert d['inbounds'][0]['listen']=='0.0.0.0'
assert e['inbounds'][0]['listen']=='::'
for config in (d,e):
    assert not any(r.get('source_ip_cidr') for r in config['route']['rules'])
    assert config['inbounds'][0]['users'][0] == {'username':'testuser','password':'example-12!!'}
    assert any(r.get('ip_is_private') and r['action']=='reject' for r in config['route']['rules'])
    assert any(r.get('network')=='udp' and r['action']=='reject' for r in config['route']['rules'])
assert any(r.get('network')=='udp' and r['action']=='reject' for r in a['route']['rules'])
assert any(r.get('ip_is_private') and r['action']=='reject' and '192.0.2.100/32' in r['ip_cidr'] for r in b['route']['rules'])
assert stat.S_IMODE((p/'local').stat().st_mode)==0o600
PY
        for bad in 0.0.0.0/0 ',' invalid '::/0'; do
            if build_config "$d/invalid" mixed 21080 0.0.0.0 "$bad" prefer_ipv4 testuser 'example-12!!' "$d/interfaces.json" 2>/dev/null; then exit 1; fi
        done
        if build_config "$d/invalid" mixed 22 127.0.0.1 '' prefer_ipv4 testuser 'example-12!!' "$d/interfaces.json" 2>/dev/null; then exit 1; fi
        if build_config "$d/invalid" mixed 21080 127.0.0.1 '' prefer_ipv4 testuser 'short' "$d/interfaces.json" 2>/dev/null; then exit 1; fi
        # Simulate Enter on the access menu. The default must not ask for an ACL.
        ask() { [[ $2 == choice ]] || return 1; printf -v "$2" '%s' ''; }
        choose_access >/dev/null || exit 1
        [[ $P_LISTEN == 0.0.0.0 && -z $P_SOURCES ]] || exit 1
        # Verify host normalization, correct IPv6 URI brackets, and no password
        # disclosure before consent. No network lookup is performed in self-test.
        [[ $(normalize_copy_host '192.0.2.10' 0.0.0.0) == '192.0.2.10' ]] || exit 1
        [[ $(normalize_copy_host '[2001:db8::10]' ::) == '2001:db8::10' ]] || exit 1
        [[ $(normalize_copy_host 'Proxy.Example.com' 0.0.0.0) == 'proxy.example.com' ]] || exit 1
        for bad_host in '0.0.0.0' 'https://proxy.example.com' 'proxy.example.com:21080' '2001:db8::10' '192.0.2.999'; do
            if normalize_copy_host "$bad_host" 0.0.0.0 >/dev/null 2>&1; then exit 1; fi
        done
        # Test public IP discovery without an external request.
        curl() {
            case $2 in
                -4) printf '%s\n' '93.184.216.34';;
                -6) printf '%s\n' '2606:4700:4700::1111';;
                *) return 1;;
            esac
        }
        [[ $(detect_copy_host 0.0.0.0) == '93.184.216.34' ]] || exit 1
        [[ $(detect_copy_host ::) == '2606:4700:4700::1111' ]] || exit 1
        [[ $(detect_copy_host 127.0.0.1) == '127.0.0.1' ]] || exit 1
        curl() { printf '%s\n' '0.0.0.0'; }
        if detect_copy_host 0.0.0.0 >/dev/null 2>&1; then exit 1; fi
        unset -f curl
        P_USER='testuser'; P_PASS='example-12!!'
        format_proxy_lines '192.0.2.10' mixed 21080 no > "$d/copy-ipv4" || exit 1
        format_proxy_lines '192.0.2.10' mixed 21080 yes > "$d/copy-auth" || exit 1
        format_proxy_lines '2001:db8::10' mixed 21080 no > "$d/copy-ipv6" || exit 1
        format_proxy_lines '2001:db8::10' socks 21080 yes > "$d/copy-socks" || exit 1
        P_PASS='test:@#%/ longpass'
        format_proxy_lines 'proxy.example.com' mixed 21080 yes > "$d/copy-escaped" || exit 1
        python3 - "$d" <<'PYCOPY' || exit 1
from pathlib import Path
import sys
p=Path(sys.argv[1]); read=lambda name:(p/name).read_text().splitlines()
assert read('copy-ipv4') == ['192.0.2.10:21080','socks5://192.0.2.10:21080','http://192.0.2.10:21080']
assert read('copy-auth') == ['192.0.2.10:21080:testuser:example-12!!','socks5://testuser:example-12%21%21@192.0.2.10:21080','http://testuser:example-12%21%21@192.0.2.10:21080']
assert read('copy-ipv6') == ['[2001:db8::10]:21080','socks5://[2001:db8::10]:21080','http://[2001:db8::10]:21080']
assert read('copy-socks') == ['[2001:db8::10]:21080:testuser:example-12!!','socks5://testuser:example-12%21%21@[2001:db8::10]:21080']
assert 'http://testuser:test%3A%40%23%25%2F%20longpass@proxy.example.com:21080' in read('copy-escaped')
assert not any(x.startswith('proxy.example.com:21080:testuser:') for x in read('copy-escaped'))
PYCOPY
        unset P_PASS P_USER
        write_unit "$d/test.service" || exit 1
        grep -q '^DynamicUser=yes$' "$d/test.service" || exit 1
        say '离线自检通过：默认全部 IPv4 监听、可选来源限制、认证、IPv4/IPv6 复制格式、URL 凭据转义、JSON、文件权限、服务定义。'
        say '尚未执行真实 sing-box 内核校验、系统服务启动或公网连通性验证。'
    )
}

menu() {
    local choice
    while true; do
        say ''
        say "========== Mixed 代理管理 v$VERSION =========="
        if managed; then if active; then say '状态：已安装 / 运行中'; else say '状态：已安装 / 未运行'; fi; else say '状态：未安装'; fi
        say ' 1. 安装 Mixed / SOCKS5 代理'
        say ' 2. 修改代理配置'
        say ' 3. 查看连接信息'
        say ' 4. 查看服务状态'
        say ' 5. 启动代理'
        say ' 6. 停止代理'
        say ' 7. 重启代理'
        say ' 8. 本机连通性测试（SOCKS5 / HTTP）'
        say ' 9. 查看最近日志'
        say '10. 更新 sing-box 官方内核'
        say '11. 恢复上一份配置'
        say '12. 卸载独立代理'
        say ' 0. 退出'
        ask '请选择操作：' choice || break
        case $choice in
            1) install_proxy || err '安装未完成。';;
            2) edit_proxy || err '修改未应用或操作已取消。';;
            3) show_info || true;;
            4) status_proxy || true;;
            5) if require_managed && load_config; then systemctl start "$SERVICE" && healthy "$P_PORT" && say '已启动。'; fi;;
            6) if require_managed; then systemctl stop "$SERVICE" && say '已停止（保留开机自启）。'; fi;;
            7) if require_managed && load_config; then "$CORE" check -c "$CONF" && systemctl restart "$SERVICE" && healthy "$P_PORT" && say '已重启。'; fi;;
            8) test_proxy || true;;
            9) if require_managed; then journalctl -u "$SERVICE" -n 50 --no-pager; fi;;
            10) update_core || err '更新未完成或操作已取消。';;
            11) restore_config || err '恢复未完成或操作已取消。';;
            12) uninstall_proxy || true;;
            0) break;;
            *) err '无效选项。';;
        esac
        unset P_PASS
        pause
    done
}
main() {
    case ${1:-} in
        --version) say "Mixed Proxy Manager v$VERSION"; return 0;;
        --help|-h) say '用法：sudo bash mixed-install.sh 或 sudo mixed-proxy'; say '离线自检：bash mixed-install.sh --self-test'; return 0;;
        --self-test) self_test; return $?;;
        '') ;;
        *) err '未知参数，使用 --help 查看帮助。'; return 1;;
    esac
    preflight || return 1
    exec 9>/run/lock/mixed-proxy.lock || return 1
    flock -n 9 || { err '已有管理操作正在执行。'; return 1; }
    WORK=$(mktemp -d /tmp/mixed-proxy-work.XXXXXXXX) || return 1
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    menu
}
main "$@"
