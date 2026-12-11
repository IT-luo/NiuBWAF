#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
temp=$(mktemp -d)
trap 'rm -f -- "$temp/"{niubwaf,build.tar.gz,SHA256SUMS,ports,output,curl,resumed,accelerator,previous,next}; rmdir -- "$temp"' EXIT
export FIXTURE="$temp"

cat >"$temp/niubwaf" <<'BIN'
#!/usr/bin/env bash
if [[ "$1" == -version ]]; then
    echo 'NiuB WAF v1.5.0'
elif [[ "$1" == -check-ports ]]; then
    printf '%s\n' "$@" >"$FIXTURE/ports"
else
    exit 1
fi
BIN
tar -czf "$temp/build.tar.gz" -C "$temp" niubwaf
printf '%s  %s\n' "$(sha256sum "$temp/build.tar.gz" | cut -d' ' -f1)" 'niubwaf-v1.5.0-linux-amd64.tar.gz' >"$temp/SHA256SUMS"
cat >"$temp/curl" <<'CURL'
#!/usr/bin/env bash
set -eu
while (($#)); do
    if [[ "$1" == -o ]]; then output=$2; shift; fi
    if [[ "$1" == --continue-at ]]; then resume=$2; shift; fi
    address=$1
    shift
done
if [[ "${GITEE_ONLY:-}" == 1 && "$address" != https://gitee.com/* ]]; then
    echo "Unexpected non-Gitee request: $address" >&2
    exit 1
fi
case "$address" in
    https://gitee.com/api/v5/repos/dklwj/NiuBWAF/releases/latest)
        printf '%s\n' '{"tag_name":"v1.5.0","prerelease":false}' >"$output"
        ;;
    */latest/download/SHA256SUMS) cp "$FIXTURE/SHA256SUMS" "$output" ;;
    */download/v1.5.0/SHA256SUMS) cp "$FIXTURE/SHA256SUMS" "$output" ;;
    https://cdn.example.test/custom/archive.tar.gz)
        printf 'accelerator used\n' >"$FIXTURE/accelerator"
        if [[ "${BAD_ACCELERATOR:-}" == 1 ]]; then printf 'not the release package' >"$output"; else cp "$FIXTURE/build.tar.gz" "$output"; fi
        ;;
    */download/v1.5.0/niubwaf-v1.5.0-linux-amd64.tar.gz)
        if [[ "${BREAK_TRANSFER:-}" == 1 ]]; then
            [[ "${resume:-}" == "-" ]] || exit 1
            if [[ ! -s "$output" ]]; then
                head -c 64 "$FIXTURE/build.tar.gz" >"$output"
                exit 28
            fi
            [[ "$(wc -c <"$output")" -eq 64 ]] || exit 1
            tail -c +65 "$FIXTURE/build.tar.gz" >>"$output"
            printf 'resumed\n' >"$FIXTURE/resumed"
        else
            cp "$FIXTURE/build.tar.gz" "$output"
        fi
        ;;
    *) echo "Unexpected fixture URL: $address" >&2; exit 1 ;;
esac
CURL
chmod 700 "$temp/curl"
export PATH="$temp:$PATH"

bash "$root/install.sh" --help >"$temp/output"
grep -q -- '--check-only' "$temp/output"
bash "$root/install.sh" --check-only --http-port 18080 --https-port 18443 --admin-port 19443 >"$temp/output"
grep -Fxq ':18080' "$temp/ports"
grep -Fxq ':18443' "$temp/ports"
grep -Fxq '0.0.0.0:19443' "$temp/ports"
bash "$root/install.sh" --check-only --admin-bind 127.0.0.1 --admin-port 19444 >"$temp/output"
grep -Fxq '127.0.0.1:19444' "$temp/ports"
if bash "$root/install.sh" --check-only --admin-bind 192.0.2.256 >"$temp/output" 2>&1; then
    echo 'invalid management address was accepted' >&2
    exit 1
fi
if bash "$root/install.sh" --check-only --http-port 443 >"$temp/output" 2>&1; then
    echo 'duplicate ports were accepted' >&2
    exit 1
fi
BREAK_TRANSFER=1 bash "$root/install.sh" --check-only --version v1.5.0 >"$temp/output"
grep -Fxq resumed "$temp/resumed"
bash "$root/install.sh" --check-only --version v1.5.0 --package-url https://cdn.example.test/custom/archive.tar.gz >"$temp/output"
grep -Fxq 'accelerator used' "$temp/accelerator"
BAD_ACCELERATOR=1 bash "$root/install.sh" --check-only --version v1.5.0 --package-url https://cdn.example.test/custom/archive.tar.gz >"$temp/output" 2>&1
grep -q '改从 GitHub' "$temp/output"
echo 'PASS interrupted transfer resumes and corrupt accelerator falls back'
GITEE_ONLY=1 bash "$root/install.sh" --source gitee --check-only --version v1.5.0 >"$temp/output"
if command -v python3 >/dev/null; then
    python3 "$root/test/install-discovery.py"
    GITEE_ONLY=1 bash "$root/install.sh" --source gitee --check-only >"$temp/output"
fi
echo 'PASS Gitee mode uses only Gitee for version, checksum and package'
printf '%064d  %s\n' 1 'niubwaf-v1.5.0-linux-amd64.tar.gz' >"$temp/SHA256SUMS"
rm -f -- "$temp/ports"
if bash "$root/install.sh" --check-only --version v1.5.0 >"$temp/output" 2>&1 || [[ -e "$temp/ports" ]]; then
    echo 'bad checksum reached port preflight' >&2
    exit 1
fi
echo 'PASS help, latest release discovery, custom ports and checksum failure'

(
    source <(sed '/^main "\$@"$/d' "$root/install.sh")
    attempts=0
    systemctl() { return 0; }
    sleep() { :; }
    curl() {
        attempts=$((attempts + 1))
        if (( attempts == 1 )); then
            [[ "$1" != *S* ]] || printf 'curl: first connection failed\n' >&2
            return 7
        fi
        return 0
    }
    wait_for_console 127.0.0.1 19443 2>"$temp/output"
    [[ "$attempts" -eq 2 && ! -s "$temp/output" ]]
)
echo 'PASS startup probe retries without printing a transient curl error'

(
    source <(sed '/^main "\$@"$/d' "$root/install.sh")
    ip() { printf '%s\n' '192.0.2.1 via 198.51.100.1 dev eth0 src 198.51.100.24 uid 0'; }
    print_console_access 0.0.0.0 9443 >"$temp/output"
    grep -Fq 'https://198.51.100.24:9443/' "$temp/output"
    print_console_access 192.0.2.24 19443 >"$temp/output"
    grep -Fq 'https://192.0.2.24:19443/' "$temp/output"
    print_console_access 127.0.0.1 9443 >"$temp/output"
    grep -Fq 'ssh -L 9443:127.0.0.1:9443' "$temp/output"
)
echo 'PASS direct browser URL and SSH hint for loopback'
(
    source <(sed '/^main "\$@"$/d' "$root/install.sh")
    expected_invocation=0123456789abcdef0123456789abcdef
    systemctl() {
        [[ "$*" == 'show niubwaf.service -p InvocationID --value' ]] || return 1
        printf '%s\n' "$expected_invocation"
    }
    journalctl() {
        [[ "${@: -1}" == "_SYSTEMD_INVOCATION_ID=$expected_invocation" ]] || return 1
        printf '%s\n' '2026/12/04 08:00:00 初始管理员密码: deadbeef01234567（仅首次初始化显示，请立即修改）'
    }
    print_initial_password >"$temp/output"
    grep -Fxq '初始密码：deadbeef01234567' "$temp/output"
    expected_invocation=''
    print_initial_password >"$temp/output"
    ! grep -q 'deadbeef' "$temp/output"
    grep -q 'journalctl' "$temp/output"
)
echo 'PASS initial password is shown only from the current start'

(
    source <(sed '/^main "\$@"$/d' "$root/install.sh")
    printf '#!/bin/bash\nprintf "NiuB WAF v1.5.1\\n"\n' >"$temp/previous"
    printf '#!/bin/bash\nprintf "NiuB WAF v1.5.2\\n"\n' >"$temp/next"
    chmod 700 "$temp/previous" "$temp/next"
    [[ "$(upgrade_action "$temp/previous" "$temp/next")" == bootstrap ]]
    [[ "$(upgrade_action "$temp/next" "$temp/next")" == repair ]]
    [[ "$(upgrade_action "$temp/next" "$temp/previous")" == bootstrap ]]
    printf '#!/bin/bash\nprintf "NiuB WAF development\\n"\n' >"$temp/previous"
    if upgrade_action "$temp/previous" "$temp/next"; then
        echo 'non-release bootstrap source was accepted' >&2
        exit 1
    fi
)
echo 'PASS stable transitions use signed manifest authorization and same-release repair'

(
    source <(sed '/^main "\$@"$/d' "$root/install.sh")
    printf '#!/bin/bash\nexit 1\n' >"$temp/previous"
    printf '#!/bin/bash\n[[ "$*" == "program-update --has-console-setup" ]]\n' >"$temp/next"
    chmod 700 "$temp/next"
    python3() { :; }
    check_console_setup "$temp/next" 0.0.0.0
    check_console_setup "$temp/next" 127.0.0.1
    if (check_console_setup "$temp/next" 192.0.2.24) >"$temp/output" 2>&1; then
        echo 'unsupported console binding silently accepted' >&2; exit 1
    fi
    if (check_console_setup "$temp/previous" 0.0.0.0) >"$temp/output" 2>&1; then
        echo 'unsigned release silently accepted' >&2; exit 1
    fi
)
echo 'PASS installer rejects missing update capability before changing the service'
