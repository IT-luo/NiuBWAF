#!/usr/bin/env bash
set -euo pipefail
umask 077

release_url=https://github.com/IT-luo/NiuBWAF/releases
install_dir=/opt/niubwaf
unit=/etc/systemd/system/niubwaf.service
stable='v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)'

usage() {
    cat <<'HELP'
用法: bash install.sh [--source github|gitee] [--version vX.Y.Z] [--http-port 80] [--https-port 443]
                     [--admin-bind 0.0.0.0] [--admin-port 9443]
                     [--mirror https://host/releases | --package-url https://host/package.tar.gz]
                     [--check-only | --upgrade]
支持 Linux x86_64。安装需要 root 和 systemd，默认可直接从浏览器访问服务器的管理端口。
--check-only 只下载、校验并检查端口。Gitee 源仅访问 Gitee，默认自动查版本需要 python3。
--package-url 指定完整的安装包地址，须与 --version 一起使用。
--upgrade 将已启用热升级的 systemd 安装升级到签名清单允许的正式版本，自动补齐管理台升级配置并保留数据。
HELP
}

fail() {
    printf 'NiuB WAF 安装失败：%s\n' "$*" >&2
    exit 1
}

normalize_port() {
    [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )) || return 1
    printf '%d\n' "$((10#$1))"
}

normalize_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3}[.]){3}[0-9]{1,3}$ ]] || return 1
    local a b c d
    IFS=. read -r a b c d <<<"$1"
    ((10#$a <= 255 && 10#$b <= 255 && 10#$c <= 255 && 10#$d <= 255)) || return 1
    printf '%d.%d.%d.%d\n' "$((10#$a))" "$((10#$b))" "$((10#$c))" "$((10#$d))"
}

print_console_access() {
    local host=$1 port=$2 detected
    if [[ "$host" == 0.0.0.0 ]]; then
        detected=$(ip -4 route get 192.0.2.1 2>/dev/null |
            awk '{for (i=1; i<NF; i++) if ($i=="src") {print $(i+1); exit}}' || true)
        host=$(normalize_ipv4 "$detected") || host='服务器IP'
    fi
    if [[ "$host" == 127.* ]]; then
        printf '远程管理：ssh -L %s:%s:%s 用户名@服务器IP\n' "$port" "$host" "$port"
        host=127.0.0.1
    fi
    printf '管理台登录地址：https://%s:%s/\n' "$host" "$port"
}

print_initial_password() {
    local invocation password attempt
    invocation=$(systemctl show niubwaf.service -p InvocationID --value 2>/dev/null) || invocation=''
    if [[ "$invocation" =~ ^[[:xdigit:]]{32}$ ]]; then
        for ((attempt=0; attempt<5; attempt++)); do
            password=$(journalctl -u niubwaf.service --no-pager -o cat "_SYSTEMD_INVOCATION_ID=$invocation" 2>/dev/null |
                awk -F '初始管理员密码: |（仅首次初始化显示，请立即修改）' '
                    NF == 3 && $2 ~ /^[[:xdigit:]]+$/ { password=$2 }
                    END { if (password != "") print password }
                ') || password=''
            if [[ -n "$password" ]]; then
                printf '初始密码：%s\n' "$password"
                return
            fi
            sleep 1
        done
    fi
    printf '未能读取初始密码，请运行：sudo journalctl -u niubwaf.service -b --no-pager | grep "初始管理员密码"\n'
}

download() {
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
        --connect-timeout 8 --max-time 180 --max-filesize "$3" -o "$2" "$1"
}

download_archive() {
    local address=$1 file=$2 sha=$3 result attempt
    local -a progress=(--silent --show-error)
    if [[ -t 2 ]]; then
        progress=(--progress-bar)
    fi
    for ((attempt=1; attempt<=3; attempt++)); do
        result=0
        curl -fSL "${progress[@]}" --proto '=https' --proto-redir '=https' --connect-timeout 8 \
            --max-time 600 --speed-time 45 --speed-limit 1024 --max-filesize 134217728 \
            --continue-at - -o "$file" "$address" || result=$?
        if [[ -s "$file" ]] && printf '%s  %s\n' "$sha" "$file" | sha256sum --check --status; then
            return 0
        fi
        case "$result" in
            0) return 2 ;; # Transfer finished, but does not match the official digest.
            33|36) rm -f -- "$file" ;; # This origin rejected resuming.
            18|28|52|55|56) ;; # Interrupted transfer; preserve received bytes.
            *) return 1 ;;
        esac
        if (( attempt < 3 )); then
            if [[ -s "$file" ]]; then
                printf '下载中断，将从已下载的位置继续（%d/3）。\n' "$((attempt+1))" >&2
            else
                printf '下载中断，重新尝试（%d/3）。\n' "$((attempt+1))" >&2
            fi
        fi
    done
    return 1
}

installed_check() {
    local load_state
    load_state=$(systemctl show niubwaf.service -p LoadState --value) ||
        fail '无法读取 systemd 服务状态'
    if [[ "$load_state" != not-found || -e "$install_dir" || -L "$install_dir" || -e "$unit" || -L "$unit" ]]; then
        fail '检测到已有服务或安装目录。请按部署文档升级现有安装。'
    fi
}

wait_for_console() {
    local host=$1 port=$2 attempt
    for ((attempt=0; attempt<35; attempt++)); do
        if systemctl is-active --quiet niubwaf.service &&
           curl -kfs --noproxy '*' --max-time 2 -o /dev/null "https://$host:$port/"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

detect_upgrade_service() {
    local pid settings
    pid=$(systemctl show niubwaf.service -p MainPID --value)
    settings=$(python3 -I - "$pid" <<'PYTHON'
from pathlib import Path
import os
import re
import ssl
import stat
import sys
import urllib.request

pid = sys.argv[1]
if not pid.isdecimal() or int(pid) < 1:
    raise SystemExit("Cannot identify the NiuBWAF supervisor")
supervisor = Path("/proc", pid)
def executable_path(process):
    executable = os.readlink(process / "exe")
    suffix = " (deleted)"
    return Path(executable[:-len(suffix)] if executable.endswith(suffix) else executable)

binary = executable_path(supervisor)
if not binary.is_absolute() or ".." in binary.parts:
    raise SystemExit("Invalid installed program path")
for path in (*reversed(binary.parents), binary):
    info = path.lstat()
    expected = stat.S_ISREG if path == binary else stat.S_ISDIR
    if info.st_uid != 0 or info.st_mode & 0o022 or not expected(info.st_mode):
        raise SystemExit("Installed program and parent directories must be controlled by root")
def child_processes(supervisor):
    # Linux records children on the thread that started them. Go may fork
    # on a thread other than the thread group leader.
    children = set()
    for thread in (supervisor / "task").iterdir():
        try:
            children.update((thread / "children").read_text().split())
        except FileNotFoundError:
            continue  # A thread can exit while enumerating /proc.
    return children

children = child_processes(supervisor)
def worker_flags(worker):
    args = iter((worker / "cmdline").read_bytes().decode().rstrip("\0").split("\0")[1:])
    flags = {"data": "data", "proxy": "", "tls": "", "admin": "127.0.0.1:9443"}
    for arg in args:
        key, sep, value = arg.lstrip("-").partition("=")
        if arg.startswith("-") and key in flags:
            flags[key] = value if sep else next(args)
    return flags

workers = {}
for child in children:
    process = Path("/proc", child)
    try:
        if executable_path(process) == binary:
            workers[child] = (process, worker_flags(process))
    except (OSError, StopIteration, UnicodeError):
        continue
if not workers:
    raise SystemExit("No NiuBWAF worker matches the supervisor executable path: " + str(binary))
if len(workers) == 1:
    worker, flags = next(iter(workers.values()))
else:
    # The listener identifies the active worker while older workers drain.
    selected = set()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
    )
    for address in {flags["admin"] for _, flags in workers.values()}:
        host, sep, port = address.rpartition(":")
        if not sep or not port.isdecimal() or not 1 <= int(port) <= 65535:
            continue
        try:
            with opener.open("https://127.0.0.1:" + port + "/_niubwaf/health", timeout=2) as response:
                active = response.headers.get("X-NiuBWAF-Worker-PID", "")
                if active in workers and workers[active][1]["admin"] == address:
                    selected.add(active)
        except OSError:
            continue
    if len(selected) != 1:
        raise SystemExit("Cannot identify active NiuBWAF worker among " + str(len(workers)) + " matching processes")
    worker, flags = workers[next(iter(selected))]
db = (worker / "cwd" / flags["data"] / "niubwaf.db").resolve()
for path in (binary, db):
    if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(path)) or not path.is_file():
        raise SystemExit("Unsupported or missing NiuBWAF path: " + str(path))
    print(path)
for key, default in (("proxy", 80), ("tls", 443), ("admin", 9443)):
    value = flags[key]
    if not value and key != "admin":
        print(default)
        continue
    host, sep, port = value.rpartition(":")
    if host not in ("", "0.0.0.0", "127.0.0.1", "localhost", "[::]") or not sep or not port.isdecimal() or not 1 <= int(port) <= 65535:
        raise SystemExit("Unsupported listener for IPv4 loopback health check: " + key)
    print(port)
PYTHON
    ) || fail '无法读取现有 systemd 安装路径或端口'
    local -a service_settings
    mapfile -t service_settings <<<"$settings"
    installed_binary=${service_settings[0]}
    database_path=${service_settings[1]}
    http_port=${service_settings[2]}
    https_port=${service_settings[3]}
    admin_port=${service_settings[4]}
}

# Identical binaries only need the final console registration. A different
# binary may be installed only via the signed transition from a supported source.
upgrade_action() {
    if cmp -s -- "$1" "$2"; then
        printf '%s\n' repair
        return
    fi
    # The signed manifest, not an installer version list, authorizes transitions.
    local current
    current=$("$1" -version) || return 1
    [[ "$current" =~ ^NiuB\ WAF\ $stable$ ]] || return 1
    printf '%s\n' bootstrap
}

check_console_setup() {
    "$1" program-update --has-console-setup >/dev/null 2>&1 ||
        fail '发行包缺少管理台升级能力，请使用正式签名发行包。现有服务未改动。'
    [[ "$2" == 0.0.0.0 || "$2" == 127.0.0.1 ]] ||
        fail '管理台自动升级需要本机环回访问，请使用 --admin-bind 0.0.0.0 或 127.0.0.1。现有服务未改动。'
    command -v python3 >/dev/null || fail '管理台升级需要 python3。现有服务未改动。'
}

save_update_ports() {
    install -d -m 0755 /etc/niubwaf
    printf '%s\n' "NIUB_UPDATE_CONSOLE=https://127.0.0.1:$3" \
        "NIUB_UPDATE_PROXY_HTTP=http://127.0.0.1:$1" \
        "NIUB_UPDATE_PROXY_HTTPS=https://127.0.0.1:$2" \
        "NIUB_UPDATE_BINARY=$installed_binary" "NIUB_UPDATE_DB=$database_path" >"$work/program-update-ports.conf"
    install -m 0644 -o root -g root "$work/program-update-ports.conf" /etc/niubwaf/program-update-ports.conf
}

main() {
    local source=github version='' mirror='' package_url='' http_port=80 https_port=443 admin_bind=0.0.0.0 admin_port=9443 check_only=0 upgrade=0
    local installed_binary=$install_dir/niubwaf database_path=$install_dir/data/niubwaf.db
    while (( $# )); do
        case "$1" in
            --help|-h) usage; return 0 ;;
            --check-only) check_only=1; shift ;;
            --upgrade) upgrade=1; shift ;;
            --source|--version|--mirror|--package-url|--http-port|--https-port|--admin-bind|--admin-port)
                (( $# >= 2 )) || fail "$1 缺少参数"
                case "$1" in
                    --source) source=$2 ;;
                    --version) version=$2 ;;
                    --mirror) mirror=${2%/} ;;
                    --package-url) package_url=$2 ;;
                    --http-port) http_port=$2 ;;
                    --https-port) https_port=$2 ;;
                    --admin-bind) admin_bind=$2 ;;
                    --admin-port) admin_port=$2 ;;
                esac
                shift 2 ;;
            *) fail "未知参数 $1，运行 --help 查看用法" ;;
        esac
    done
    case "$source" in
        github) ;;
        gitee)
            [[ -z "$mirror" && -z "$package_url" ]] || fail 'Gitee 模式使用 Gitee 的正式发行附件'
            release_url=https://gitee.com/dklwj/NiuBWAF/releases
            ;;
        *) fail '下载源只支持 github 或 gitee' ;;
    esac
    [[ -z "$version" || "$version" =~ ^$stable$ ]] || fail '版本须为正式版标签，例如 v1.5.0'
    [[ -z "$mirror" || "$mirror" =~ ^https://[a-zA-Z0-9.:-]+(/[a-zA-Z0-9._/-]*)?$ ]] ||
        fail '镜像须为 HTTPS 目录地址'
    if [[ -n "$package_url" ]]; then
        [[ -n "$version" && -z "$mirror" ]] || fail '--package-url 须与 --version 一起使用，且不能同时指定 --mirror'
        [[ "$package_url" =~ ^https://[a-zA-Z0-9.:-]+/[^[:space:]]+$ ]] ||
            fail '安装包须为完整的 HTTPS 地址'
    fi
    http_port=$(normalize_port "$http_port") || fail 'HTTP 端口必须为 1–65535'
    https_port=$(normalize_port "$https_port") || fail 'HTTPS 端口必须为 1–65535'
    admin_bind=$(normalize_ipv4 "$admin_bind") || fail '管理台监听地址必须为有效的 IPv4 地址'
    admin_port=$(normalize_port "$admin_port") || fail '管理台端口必须为 1–65535'
    [[ "$http_port" != "$https_port" && "$http_port" != "$admin_port" && "$https_port" != "$admin_port" ]] ||
        fail 'HTTP、HTTPS 和管理台端口必须不同'
    [[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || fail '只支持 Linux x86_64'

    (( !upgrade || !check_only )) || fail '--upgrade 与 --check-only 不能同时使用'
    local tool
    for tool in curl tar sha256sum awk mktemp; do
        command -v "$tool" >/dev/null || fail "缺少命令 $tool，请先安装"
    done
    if (( ! check_only )); then
        (( EUID == 0 )) || fail '请使用 sudo 或 root 运行'
        [[ -d /run/systemd/system ]] || fail '需要正在运行的 systemd'
        for tool in systemctl flock install useradd id; do
            command -v "$tool" >/dev/null || fail "缺少命令 $tool，请先安装"
        done
        exec 9>/run/lock/niubwaf-install.lock
        flock -n 9 || fail '另一个安装任务正在运行'
        if (( upgrade )); then
            systemctl is-active --quiet niubwaf.service || fail 'NiuB WAF 服务未运行'
            detect_upgrade_service
            [[ "$(systemctl show niubwaf.service -p User --value)" == niubwaf ]] ||
                fail '过渡升级需要 niubwaf 服务账号'
            curl -kfSs --noproxy '*' --max-time 3 -o /dev/null "https://127.0.0.1:$admin_port/" ||
                fail '过渡升级要求本机通过环回地址访问原管理端口，请核对 --admin-port 和管理监听地址'
        else
            installed_check
        fi
    fi

    local sums_url package sha archive bin
    work=$(mktemp -d)
    trap 'rm -f -- "$work/SHA256SUMS" "$work/package.tar.gz" "$work/meta.json" "$work/niubwaf" "$work/niubwaf.service" "$work/program-update-ports.conf"; rmdir -- "$work"' EXIT
    if [[ "$source" == gitee && -z "$version" ]]; then
        command -v python3 >/dev/null || fail '自动检查 Gitee 最新版需要 python3，也可用 --version 指定版本'
        download 'https://gitee.com/api/v5/repos/dklwj/NiuBWAF/releases/latest' "$work/meta.json" 262144 ||
            fail '无法读取 Gitee 最新正式版信息'
        version=$(python3 -c 'import json, sys; release = json.load(sys.stdin); sys.exit("不是正式版") if release.get("prerelease") or release.get("draft") else print(release["tag_name"])' <"$work/meta.json") ||
            fail 'Gitee 发行版信息无效'
        [[ "$version" =~ ^$stable$ ]] || fail 'Gitee 未提供有效的正式版标签'
    fi
    if [[ -n "$version" ]]; then
        sums_url="$release_url/download/$version/SHA256SUMS"
    else
        sums_url="$release_url/latest/download/SHA256SUMS"
    fi
    download "$sums_url" "$work/SHA256SUMS" 65536 || fail "无法读取 $source 发布校验清单"
    if [[ -z "$version" ]]; then
        package=$(awk -v pattern="^niubwaf-$stable-linux-amd64[.]tar[.]gz$" '
            { sub(/\r$/, "", $2) }
            $2 ~ pattern { print $2; count++ }
            END { if (count != 1) exit 1 }
        ' "$work/SHA256SUMS") || fail '最新发布未提供唯一的 Linux amd64 正式版安装包'
        version=${package#niubwaf-}
        version=${version%-linux-amd64.tar.gz}
    fi
    package="niubwaf-$version-linux-amd64.tar.gz"
    sha=$(awk -v name="$package" '
        { sub(/\r$/, "", $2) }
        $2 == name { print $1; count++ }
        END { if (count != 1) exit 1 }
    ' "$work/SHA256SUMS") || fail "校验清单没有唯一的 $package 条目"
    [[ "$sha" =~ ^[0-9a-fA-F]{64}$ ]] || fail '校验清单中的 SHA-256 无效'
    archive="$work/package.tar.gz"
    printf '准备安装 NiuB WAF %s\n' "$version"
    if [[ -n "$mirror" ]]; then
        package_url="$mirror/download/$version/$package"
    fi
    if [[ -n "$package_url" ]] && download_archive "$package_url" "$archive" "$sha"; then
        printf '镜像安装包已通过官方 SHA-256 校验。\n'
    else
        if [[ -n "$package_url" ]]; then
            printf '镜像不可用或校验失败，改从 GitHub 下载。\n' >&2
            rm -f -- "$archive"
        fi
        download_archive "$release_url/download/$version/$package" "$archive" "$sha" || {
            if [[ $? == 2 ]]; then fail '安装包 SHA-256 校验失败'; fi
            fail '无法下载安装包'
        }
    fi
    bin="$work/niubwaf"
    tar -xOzf "$archive" niubwaf >"$bin" || fail '安装包中未找到 NiuB WAF 程序'
    chmod 700 "$bin"
    [[ "$("$bin" -version)" == "NiuB WAF $version" ]] || fail '程序版本或运行平台不符'
    if (( ! check_only )); then
        check_console_setup "$bin" "$admin_bind"
    fi
    if (( upgrade )); then
        if [[ "$installed_binary" != /opt/niubwaf/niubwaf || "$database_path" != /opt/niubwaf/data/niubwaf.db ]]; then
            "$bin" program-update --has-custom-update-path >/dev/null 2>&1 ||
                fail '目标发行包尚未支持自定义安装路径，现有服务未改动'
        fi
        local action
        action=$(upgrade_action "$installed_binary" "$bin") ||
            fail '升级需要正式来源版本，兼容性由目标发行包签名清单验证'
        # Bootstrap enables the dispatcher before returning. Persist the detected
        # paths and ports first so its first invocation uses this installation.
        save_update_ports "$http_port" "$https_port" "$admin_port"
        if [[ "$action" == bootstrap ]]; then
            NIUB_UPDATE_SOURCE="$source" NIUB_UPDATE_BINARY="$installed_binary" NIUB_UPDATE_DB="$database_path" \
                NIUB_UPDATE_BOOTSTRAP_DIGEST="${sha,,}" \
                NIUB_UPDATE_CONSOLE="https://127.0.0.1:$admin_port" \
                NIUB_UPDATE_PROXY_HTTP="http://127.0.0.1:$http_port" \
                NIUB_UPDATE_PROXY_HTTPS="https://127.0.0.1:$https_port" \
                "$bin" program-update --bootstrap || fail '签名验证或热切换未完成，请查看上述输出'
        fi
        NIUB_UPDATE_BINARY="$installed_binary" "$installed_binary" program-update --setup-console ||
            fail "主程序已切换至 $version，但控制台升级配置未完成。请修复配置错误后重跑 --upgrade --version $version。"
        printf '升级成功：NiuB WAF %s 已接管，后续可在控制台更新。\n' "$version"
        return 0
    fi
    "$bin" -check-ports -proxy ":$http_port" -tls ":$https_port" -admin "$admin_bind:$admin_port" ||
        fail '端口检查失败。请释放端口，或用 --http-port、--https-port、--admin-port 指定端口。'
    if (( check_only )); then
        printf '安装包校验与端口检查通过。\n'
        return 0
    fi

    installed_check
    if ! id niubwaf >/dev/null 2>&1; then
        useradd --system --user-group --no-create-home --shell /usr/sbin/nologin niubwaf
    fi
    [[ "$(id -u niubwaf)" != 0 ]] || fail 'niubwaf 运行账号不能是 root'
    local runtime_group
    runtime_group=$(id -gn niubwaf)
    mkdir -m 0755 -- "$install_dir"
    install -d -m 0700 -o niubwaf -g "$runtime_group" "$install_dir/data"
    install -m 0755 -o root -g root "$bin" "$install_dir/niubwaf"
    cat >"$work/niubwaf.service" <<UNIT
[Unit]
Description=NiuB WAF
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=niubwaf
Group=$runtime_group
WorkingDirectory=$install_dir
ExecStart=$install_dir/niubwaf -proxy :$http_port -tls :$https_port -admin $admin_bind:$admin_port -data $install_dir/data -hot-upgrade
ExecReload=/bin/kill -HUP \$MAINPID
Restart=on-failure
RestartSec=3s
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=full
ReadWritePaths=$install_dir/data
PrivateTmp=true
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
UNIT
    install -m 0644 -o root -g root "$work/niubwaf.service" "$unit"
    systemctl daemon-reload
    save_update_ports "$http_port" "$https_port" "$admin_port"
    if ! "$install_dir/niubwaf" program-update --setup-console; then
        fail '控制台升级配置失败，安装未完成，请检查上述错误。'
    fi
    if systemctl enable --now niubwaf.service; then
        local probe_host=$admin_bind
        if [[ "$probe_host" == 0.0.0.0 ]]; then
            probe_host=127.0.0.1
        fi
        printf '正在启动 NiuB WAF，等待管理台就绪…\n'
        if wait_for_console "$probe_host" "$admin_port"; then
            printf '安装成功：HTTP %s，HTTPS %s\n' "$http_port" "$https_port"
            print_console_access "$admin_bind" "$admin_port"
            printf '初始账号：admin\n'
            print_initial_password
            printf '首次登录后请按提示修改初始密码。\n'
            return 0
        fi
    fi
    systemctl disable --now niubwaf.service || true
    fail '服务未通过启动检查，已保留文件供排查。请查看 sudo journalctl -u niubwaf.service -n 50 --no-pager'
}

main "$@"
