#!/usr/bin/env bash
set -euo pipefail
umask 077

release_url=https://github.com/IT-luo/NiuBWAF/releases
install_dir=/opt/niubwaf
unit=/etc/systemd/system/niubwaf.service
stable='v(0|[1-9][0-9]*)[.](0|[1-9][0-9]*)[.](0|[1-9][0-9]*)'

usage() {
    cat <<'HELP'
用法: bash install.sh [--version vX.Y.Z] [--http-port 80] [--https-port 443]
                     [--admin-port 9443] [--mirror https://host/releases] [--check-only]
支持 Linux x86_64。安装需要 root 和 systemd，管理台仅监听 127.0.0.1。
--check-only 只下载、校验并检查端口。--mirror 仅替代安装包下载，仍由 GitHub 提供校验值。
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

download() {
    curl -fsSL --proto '=https' --proto-redir '=https' --retry 2 \
        --connect-timeout 8 --max-time 180 --max-filesize "$3" -o "$2" "$1"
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
    local port=$1 attempt
    for ((attempt=0; attempt<35; attempt++)); do
        if systemctl is-active --quiet niubwaf.service &&
           curl -kfs --noproxy '*' --max-time 2 -o /dev/null "https://127.0.0.1:$port/"; then
            return 0
        fi
        sleep 1
    done
    return 1
}

main() {
    local version='' mirror='' http_port=80 https_port=443 admin_port=9443 check_only=0
    while (( $# )); do
        case "$1" in
            --help|-h) usage; return 0 ;;
            --check-only) check_only=1; shift ;;
            --version|--mirror|--http-port|--https-port|--admin-port)
                (( $# >= 2 )) || fail "$1 缺少参数"
                case "$1" in
                    --version) version=$2 ;;
                    --mirror) mirror=${2%/} ;;
                    --http-port) http_port=$2 ;;
                    --https-port) https_port=$2 ;;
                    --admin-port) admin_port=$2 ;;
                esac
                shift 2 ;;
            *) fail "未知参数 $1，运行 --help 查看用法" ;;
        esac
    done
    [[ -z "$version" || "$version" =~ ^$stable$ ]] || fail '版本须为正式版标签，例如 v1.5.0'
    [[ -z "$mirror" || "$mirror" =~ ^https://[a-zA-Z0-9.:-]+(/[a-zA-Z0-9._/-]*)?$ ]] ||
        fail '镜像须为 HTTPS 目录地址'
    http_port=$(normalize_port "$http_port") || fail 'HTTP 端口必须为 1–65535'
    https_port=$(normalize_port "$https_port") || fail 'HTTPS 端口必须为 1–65535'
    admin_port=$(normalize_port "$admin_port") || fail '管理台端口必须为 1–65535'
    [[ "$http_port" != "$https_port" && "$http_port" != "$admin_port" && "$https_port" != "$admin_port" ]] ||
        fail 'HTTP、HTTPS 和管理台端口必须不同'
    [[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || fail '只支持 Linux x86_64'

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
        installed_check
    fi

    local sums_url package sha archive bin
    work=$(mktemp -d)
    trap 'rm -f -- "$work/SHA256SUMS" "$work/package.tar.gz" "$work/niubwaf" "$work/niubwaf.service"; rmdir -- "$work"' EXIT
    if [[ -n "$version" ]]; then
        sums_url="$release_url/download/$version/SHA256SUMS"
    else
        sums_url="$release_url/latest/download/SHA256SUMS"
    fi
    download "$sums_url" "$work/SHA256SUMS" 65536 || fail '无法读取 GitHub 发布校验清单'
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
    if [[ -n "$mirror" ]] &&
       download "$mirror/download/$version/$package" "$archive" 134217728 &&
       printf '%s  %s\n' "$sha" "$archive" | sha256sum --check --status; then
        printf '镜像安装包已通过官方 SHA-256 校验。\n'
    else
        [[ -z "$mirror" ]] || printf '镜像不可用或校验失败，改从 GitHub 下载。\n' >&2
        download "$release_url/download/$version/$package" "$archive" 134217728 || fail '无法下载安装包'
        printf '%s  %s\n' "$sha" "$archive" | sha256sum --check --status || fail '安装包 SHA-256 校验失败'
    fi
    bin="$work/niubwaf"
    tar -xOzf "$archive" niubwaf >"$bin" || fail '安装包中未找到 NiuB WAF 程序'
    chmod 700 "$bin"
    [[ "$("$bin" -version)" == "NiuB WAF $version" ]] || fail '程序版本或运行平台不符'
    "$bin" -check-ports -proxy ":$http_port" -tls ":$https_port" -admin "127.0.0.1:$admin_port" ||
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
ExecStart=$install_dir/niubwaf -proxy :$http_port -tls :$https_port -admin 127.0.0.1:$admin_port -data $install_dir/data -hot-upgrade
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
    if systemctl enable --now niubwaf.service; then
        printf '正在启动 NiuB WAF，等待管理台就绪…\n'
        if wait_for_console "$admin_port"; then
            printf '安装成功：HTTP %s，HTTPS %s，管理台 https://127.0.0.1:%s/\n' "$http_port" "$https_port" "$admin_port"
            printf '初始密码：sudo journalctl -u niubwaf.service --no-pager | grep "初始管理员密码"\n'
            printf '远程管理：ssh -L %s:127.0.0.1:%s 用户名@服务器IP\n' "$admin_port" "$admin_port"
            return 0
        fi
    fi
    systemctl disable --now niubwaf.service || true
    fail '服务未通过启动检查，已保留文件供排查。请查看 sudo journalctl -u niubwaf.service -n 50 --no-pager'
}

main "$@"
