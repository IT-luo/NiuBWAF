package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestBootstrapIsDocumented(t *testing.T) {
	handled, err := runProgramUpdateCommand([]string{"program-update", "--bootstrap", "invalid"})
	if !handled || err == nil || !strings.Contains(err.Error(), "bootstrap") {
		t.Fatalf("bootstrap should reject unsupported arguments, got %v", err)
	}
	if runtime.GOOS != "linux" {
		return
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestProgramUpdateHelpProcess$")
	cmd.Env = append(os.Environ(), "NIUB_TEST_PROGRAM_UPDATE_HELP=1")
	body, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(body), "--bootstrap") {
		t.Fatalf("bootstrap missing from help: %s (%v)", body, err)
	}
}

func TestProgramUpdateHealthDeadline(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	script := strings.ReplaceAll(programUpdateScript, "\r\n", "\n")
	_, budget, ok := strings.Cut(script, "\nworker_health_seconds=")
	budget, _, _ = strings.Cut(budget, "\n")
	_, poll, found := strings.Cut(script, "\nsystemctl reload \"$unit\"\n")
	if !ok || !found {
		t.Fatal("missing worker polling budget or reload")
	}
	for _, tc := range []struct {
		name, mode string
		wantOK     bool
	}{
		{"default", "default", true},
		{"unhealthy worker", "unhealthy", false},
		{"canary recovered", "recovered", true},
		{"canary failed", "failed", false},
		{"old worker still present", "old-worker", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bash, "-c", `set -eu
unit=test version=v1 worker=0 probe_http=0 probe_https=0 pending=unused state=unused
canary_host=
case "$MODE" in
    recovered|failed) canary_host=canary.example.test ;;
    old-worker) canary_host=canary.example.test worker=self ;;
esac
SECONDS=0
systemctl() { return 0; }
verify_worker() { [[ $MODE != unhealthy && $SECONDS -ge 95 ]]; }
verify_forwarding_canary() {
    [[ $MODE != old-worker ]] || exit 56
    [[ -z $canary_host || ( $MODE == recovered && $SECONDS -ge 110 ) ]]
}
sleep() { SECONDS=$((SECONDS+5)); if (( SECONDS > 150 )); then exit 55; fi; }
rm() { :; }
sync() { :; }
worker_health_seconds=`+budget+"\n"+poll)
			cmd.Env = append(os.Environ(), "MODE="+tc.mode)
			output, err := cmd.CombinedOutput()
			if tc.wantOK && (err != nil || !strings.Contains(string(output), "is active")) ||
				!tc.wantOK && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 || !strings.Contains(string(output), "did not pass")) {
				t.Fatalf("%v, %s", err, output)
			}
		})
	}
}

func TestLinuxUpdateRollbackRequiresHealthFromRestoredWorker(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	script := strings.ReplaceAll(programUpdateScript, "\r\n", "\n")
	_, restore, found := strings.Cut(script, "\nwait_for_restored_worker() {")
	restore, _, end := strings.Cut(restore, "\nif [[ -f \"$pending\" ]]; then")
	if !found || !end {
		t.Fatal("missing rollback function")
	}
	for _, mode := range []string{"foreign", "restored", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			cmd := exec.Command(bash, "-c", `set -eu
pending=unused backup=unused restore=unused binary=unused state=unused unit=unused restore_database_pending=unused
worker_health_seconds=3
cat() { if [[ $MODE == legacy ]]; then echo v1.5.0; else echo v1.5.4; fi; }
cp() { :; }
mv() { :; }
sync() { :; }
rm() { echo cleared; }
sleep() { SECONDS=$((SECONDS+1)); }
systemctl() { if [[ $1 == show ]]; then echo 42; fi; }
console_get() { echo v1.5.4; }
active_worker() { echo 111; }
verify_worker() { [[ $MODE == restored && $1 == v1.5.4 && $2 == '' && $pid == 42 ]]; }
wait_for_restored_worker() {`+restore+`
legacy_database_requires_restore() { return 1; }
restore_previous_database() { return 1; }
restore_previous`)
			cmd.Env = append(os.Environ(), "MODE="+mode)
			out, err := cmd.CombinedOutput()
			wantSuccess := mode == "restored"
			if (err == nil) != wantSuccess || strings.Contains(string(out), "cleared") != wantSuccess {
				t.Fatalf("rollback: %v, output %s", err, out)
			}
		})
	}
}

func TestLinuxBootstrapPinsInstallerTargetAndDigest(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	script := strings.ReplaceAll(programUpdateScript, "\r\n", "\n")
	_, block, found := strings.Cut(script, "\nfetch_binary=$binary\n")
	block, _, end := strings.Cut(block, "\nrm -f -- \"$candidate\"")
	if !found || !end {
		t.Fatal("missing bootstrap gate")
	}
	for _, source := range []string{"v1.5.0", "v1.5.1", "v1.5.2", "v1.5.4", "dev"} {
		t.Run(source, func(t *testing.T) {
			cmd := exec.Command(bash, "-c", `set -eu
current=$1 mode=--bootstrap binary=/usr/bin/true key_to_check=present state=unused
NIUB_UPDATE_BOOTSTRAP_EXECUTABLE=$binary
NIUB_UPDATE_BOOTSTRAP_VERSION=v1.5.5
NIUB_UPDATE_BOOTSTRAP_DIGEST=$2
NIUB_UPDATE_EMBEDDED_PUBLIC_KEY=key
rm() { :; }
`+block+`
[[ "$expected" == "$NIUB_UPDATE_BOOTSTRAP_VERSION" && "$expected_digest" == "$NIUB_UPDATE_BOOTSTRAP_DIGEST" ]]`, "bootstrap", source, strings.Repeat("a", 64))
			if out, err := cmd.CombinedOutput(); (err == nil) != (source != "dev") {
				t.Fatalf("bootstrap %s: %v, %s", source, err, out)
			}
		})
	}
}

func TestLinuxUpdateRetirementCheckRejectsHTTPError(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	script := strings.ReplaceAll(programUpdateScript, "\r\n", "\n")
	_, capacity, found := strings.Cut(script, "\ncheck_retiring_capacity() {")
	capacity, _, end := strings.Cut(capacity, "\n# Linux allows")
	if !found || !end {
		t.Fatal("missing retirement check")
	}
	cmd := exec.Command(bash, "-c", `set -eu
console=https://127.0.0.1
curl() { [[ $1 != *f* ]]; }
check_retiring_capacity() {`+capacity+"\ncheck_retiring_capacity")
	if out, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("accepted an HTTP error from the health endpoint: %s", out)
	}
}

func TestLinuxLegacyRollbackDetectsNewConfiguration(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	pythonName := "python3"
	if runtime.GOOS == "windows" {
		pythonName = "python"
	}
	python, err := exec.LookPath(pythonName)
	if err != nil {
		t.Skip("requires Python with SQLite")
	}
	script := strings.ReplaceAll(programUpdateScript, "\r\n", "\n")
	_, check, found := strings.Cut(script, "\nlegacy_database_requires_restore() {")
	check, _, end := strings.Cut(check, "\nrestore_previous_database() {")
	if !found || !end {
		t.Fatal("missing legacy compatibility check")
	}
	for _, tc := range []struct {
		name, sql    string
		incompatible bool
	}{
		{"ordinary origin", `CREATE TABLE sites(upstream); INSERT INTO sites VALUES('http://127.0.0.1');`, false},
		{"static origin", `CREATE TABLE sites(upstream); INSERT INTO sites VALUES('static://docs');`, true},
		{"city matching", `CREATE TABLE custom_rules(conditions); INSERT INTO custom_rules VALUES('[{"field":"city"}]');`, true},
		{"extended upload", `CREATE TABLE site_upload_policies(policies); INSERT INTO site_upload_policies VALUES('[{"max_body_mib":512}]');`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "waf.db")
			db, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			_, execErr := db.Exec(tc.sql)
			closeErr := db.Close()
			if execErr != nil || closeErr != nil {
				t.Fatalf("initialize fixture: %v, %v", execErr, closeErr)
			}
			cmd := exec.Command(bash, "-c", `set -eu
db=$1
python3() { "$NIUB_TEST_PYTHON" "$@"; }
legacy_database_requires_restore() {`+check+`
legacy_database_requires_restore v1.5.4`, "legacy-check", path)
			cmd.Env = append(os.Environ(), "NIUB_TEST_PYTHON="+filepath.ToSlash(python))
			if out, err := cmd.CombinedOutput(); (err == nil) != tc.incompatible || len(out) != 0 {
				t.Fatalf("legacy compatibility: %v, %s", err, out)
			}
		})
	}
}

func TestLinuxUpdateRefreshesUnitsBeforeCommitting(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	script := strings.ReplaceAll(programUpdateScript, "\r\n", "\n")
	_, poll, found := strings.Cut(script, "\nsystemctl reload \"$unit\"\n")
	if !found {
		t.Fatal("missing activation checks")
	}
	for _, outcome := range []string{"success", "failed"} {
		t.Run(outcome, func(t *testing.T) {
			cmd := exec.Command(bash, "-c", `set -eu
unit=niubwaf.service binary=refresh version=v1.5.5 worker=old
probe_http=0 probe_https=0 canary_host='' pending=unused state=unused worker_health_seconds=120
systemctl() { :; }
verify_worker() { :; }
verify_forwarding_canary() { :; }
refresh() { [[ $* == 'program-update --setup-console' ]] || exit 3; echo refreshed; [[ $1 && $OUTCOME == success ]]; }
rm() { echo cleared; }
sync() { :; }
`+poll)
			cmd.Env = append(os.Environ(), "OUTCOME="+outcome)
			output, err := cmd.CombinedOutput()
			wantOK := outcome == "success"
			if (err == nil) != wantOK || !strings.Contains(string(output), "refreshed") || strings.Contains(string(output), "cleared") != wantOK {
				t.Fatalf("setup %s: %v, %s", outcome, err, output)
			}
		})
	}
}

func TestProgramUpdateForwardingCanary(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	python, err := exec.LookPath("python3")
	if runtime.GOOS == "windows" {
		python, err = exec.LookPath("python")
	}
	if err != nil {
		t.Skip("requires Python with sqlite3 and ssl")
	}
	script := strings.ReplaceAll(programUpdateScript, "\r\n", "\n")
	_, probe, found := strings.Cut(script, "\nverify_forwarding_canary() {")
	probe, _, end := strings.Cut(probe, "\nactive_worker() {")
	if !found || !end {
		t.Fatal("missing forwarding probe")
	}
	const host, token, path = "canary.example.com", "test-static-canary-2026", "/niubwaf-upgrade-canary.txt"
	body := token + "\n"
	dbPath := filepath.Join(t.TempDir(), "sites.db")
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE sites (domain TEXT PRIMARY KEY, enabled INTEGER, upstream TEXT)"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, content string
		status, size  int
		wrongRoute    bool
		ok            bool
	}{
		{"exact", body, 200, len(body), false, true},
		{"wrong bytes", strings.Repeat("x", len(body)), 200, len(body), false, false},
		{"extra bytes", body + "extra", 200, len(body) + 5, false, false},
		{"truncated", body[:len(body)-1], 200, len(body), false, false},
		{"redirect", body, 302, len(body), false, false},
		{"wrong upstream configuration", body, 200, len(body), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits := make(chan struct{}, 1)
			origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.RequestURI() != path || r.Header.Get("Accept-Encoding") != "identity" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				select {
				case hits <- struct{}{}:
				default:
				}
				w.Header().Set("Content-Length", strconv.Itoa(tc.size))
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.content))
			}))
			defer origin.Close()
			originURL, _ := url.Parse(origin.URL)
			upstream := origin.URL
			if tc.wrongRoute {
				upstream += "/another-path"
			}
			if _, err := db.Exec("INSERT OR REPLACE INTO sites VALUES (?, 1, ?)", host, upstream); err != nil {
				t.Fatal(err)
			}
			reverse := httputil.NewSingleHostReverseProxy(originURL)
			var frontRequests atomic.Int32
			front := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				frontRequests.Add(1)
				if r.Host != host || r.TLS.ServerName != host {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				reverse.ServeHTTP(w, r)
			}))
			front.StartTLS()
			defer front.Close()
			port := strconv.Itoa(front.Listener.Addr().(*net.TCPAddr).Port)
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: front.Certificate().Raw})
			run := func(probeHost string) ([]byte, error) {
				ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
				defer cancel()
				// Allow for Python's cold startup on hosted Windows runners. The
				// production watchdog and the probe's socket timeout are unchanged.
				cmd := exec.CommandContext(ctx, bash, "-c", `set -eu
timeout() { command timeout 25s "$NIUB_TEST_CANARY_PYTHON" "${@:3}"; }
db=$1 canary_host=$2 canary_port=$3 canary_upstream_port=$4 canary_token=$5 canary_ca=$6
verify_forwarding_canary() {`+probe+"\nverify_forwarding_canary", "canary-test", dbPath, probeHost, port,
					originURL.Port(), token, base64.StdEncoding.EncodeToString(ca))
				cmd.Env = append(os.Environ(), "NIUB_TEST_CANARY_PYTHON="+filepath.ToSlash(python), "MSYS2_ARG_CONV_EXCL=*")
				out, err := cmd.CombinedOutput()
				if ctx.Err() != nil || (cmd.ProcessState != nil && cmd.ProcessState.ExitCode() == 124) {
					t.Fatalf("canary fixture timed out: %v\n%s", err, out)
				}
				return out, err
			}
			out, err := run(host)
			if (err == nil) != tc.ok {
				t.Fatalf("success=%v, want %v: %v\n%s", err == nil, tc.ok, err, out)
			}
			if (len(hits) != 0) == tc.wrongRoute {
				t.Fatalf("origin hits=%d, wrongRoute=%v: %s", len(hits), tc.wrongRoute, out)
			}
			if tc.ok {
				<-hits
				const wrongHost = "wrong-name.example.test"
				if _, err := db.Exec("INSERT INTO sites VALUES (?, 1, ?)", wrongHost, upstream); err != nil {
					t.Fatal(err)
				}
				if out, err := run(wrongHost); err == nil || frontRequests.Load() != 1 {
					t.Fatalf("accepted a certificate for the wrong host: %v, %s", err, out)
				}
			}
		})
	}
}

func TestProgramUpdateHelpProcess(t *testing.T) {
	if os.Getenv("NIUB_TEST_PROGRAM_UPDATE_HELP") != "1" {
		return
	}
	if _, err := runProgramUpdateCommand([]string{"program-update", "--help"}); err != nil {
		t.Fatal(err)
	}
}

func TestProgramUpdateTemplateApplyArgument(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	_, shell, found := strings.Cut(programUpdateConsoleService, "ExecStart=/bin/sh -c '")
	shell, _, end := strings.Cut(shell, "' niubwaf %i")
	if !found || !end {
		t.Fatal("unexpected template command")
	}
	// systemd expands its own dollar and percent escapes before invoking sh.
	shell = strings.NewReplacer("$$", "$", "%%", "%").Replace(shell)
	release := "github-v1.6.0-" + strings.Repeat("a", 64)
	for _, instance := range []string{release, release + "_0123456789abcdef"} {
		cmd := exec.Command(bash, "-c", shell, "niubwaf", instance)
		cmd.Env = append(os.Environ(), "NIUB_UPDATE_BINARY=/bin/echo")
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "program-update --apply "+release {
			t.Fatalf("instance %s: %s (%v)", instance, out, err)
		}
	}
}
