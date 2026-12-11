package main

import (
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
		{"console setup failed", "setup-failed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(bash, "-c", `set -eu
unit=test version=v1 worker=0 probe_http=0 probe_https=0 pending=unused state=unused binary=setup_binary
setup_done=0
setup_binary() {
    [[ "$*" == 'program-update --setup-console' && "$NIUB_UPDATE_BINARY" == setup_binary ]] || exit 57
    setup_done=1
    [[ $MODE != setup-failed ]]
}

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
rm() { [[ $setup_done == 1 && $MODE != setup-failed ]] || exit 58; }
sync() { :; }
worker_health_seconds=`+budget+"\n"+poll)
			cmd.Env = append(os.Environ(), "MODE="+tc.mode)
			output, err := cmd.CombinedOutput()
			if tc.wantOK && (err != nil || !strings.Contains(string(output), "is active")) ||
				!tc.wantOK && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() != 1 ||
					(!strings.Contains(string(output), "did not pass") && !strings.Contains(string(output), "Console update setup failed"))) {
				t.Fatalf("%v, %s", err, output)
			}
		})
	}
}

func TestBootstrapSourceVersionGate(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	script := strings.ReplaceAll(programUpdateScript, "\r\n", "\n")
	_, block, ok := strings.Cut(script, "fetch_binary=$binary\nif [[ \"$mode\" == --bootstrap ]]; then\n")
	gate, _, end := strings.Cut(block, "    fetch_binary=$NIUB_UPDATE_BOOTSTRAP_EXECUTABLE")
	if !ok || !end {
		t.Fatal("missing bootstrap source gate")
	}
	for _, version := range []string{"v1.5.0", "v1.5.1", "v1.5.2", "v1.5.3", "development", "v1.5.2-rc.1"} {
		t.Run(version, func(t *testing.T) {
			cmd := exec.Command(bash, "-c", "set -eu\nNIUB_UPDATE_BOOTSTRAP_EXECUTABLE=/bin/true\nNIUB_UPDATE_EMBEDDED_PUBLIC_KEY=fixture\n"+gate)
			cmd.Env = append(os.Environ(), "current="+version)
			output, err := cmd.CombinedOutput()
			wantOK := version != "development" && version != "v1.5.2-rc.1"
			if (err == nil) != wantOK {
				t.Fatalf("bootstrap source %s: %v, %s", version, err, output)
			}
		})
	}
}

func TestProgramUpdateForwardingCanary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the systemd updater and its GNU timeout probe are Linux-only")
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("requires bash")
	}
	python, err := exec.LookPath("python3")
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
				cmd := exec.Command(bash, "-c", `set -eu
timeout() { command timeout "$1" "$NIUB_TEST_CANARY_PYTHON" "${@:3}"; }
db=$1 canary_host=$2 canary_port=$3 canary_upstream_port=$4 canary_token=$5 canary_ca=$6
verify_forwarding_canary() {`+probe+"\nverify_forwarding_canary", "canary-test", dbPath, probeHost, port,
					originURL.Port(), token, base64.StdEncoding.EncodeToString(ca))
				cmd.Env = append(os.Environ(), "NIUB_TEST_CANARY_PYTHON="+filepath.ToSlash(python), "MSYS2_ARG_CONV_EXCL=*")
				return cmd.CombinedOutput()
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
