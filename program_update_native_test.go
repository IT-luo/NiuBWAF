//go:build upgradeintegration && (linux || windows)

package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"niubwaf/internal/programupdate"
	"niubwaf/internal/store"
)

// This test reserves the production service name and is only for disposable CI
// machines. It uses isolated data, a loopback feed and an ephemeral signing key.
func TestNativeOneClickUpgrade(t *testing.T) {
	if os.Getenv("NIUBWAF_RUN_NATIVE_UPGRADE") != "1" {
		t.Skip("requires a disposable native service runner")
	}
	dir := t.TempDir()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "native upgrade fixture") }))
	defer upstream.Close()
	feedDir := filepath.Join(dir, "feed")
	var latest atomic.Value
	latest.Store("v18.0.1")
	feed, cert := nativeFeed(t, dir, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
		if len(parts) != 3 {
			http.NotFound(w, r)
			return
		}
		v := parts[1]
		if parts[0] == "latest" && parts[1] == "download" {
			v = latest.Load().(string)
		} else if parts[0] != "download" {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(feedDir, v, filepath.Base(parts[2])))
	}))
	key := filepath.Join(dir, "publisher")
	if err := programupdate.RunPublisher([]string{"-generate-key", key}, io.Discard); err != nil {
		t.Fatal(err)
	}
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	old := buildNativeVersion(t, dir, "v18.0.0", strings.TrimSpace(string(public)))
	newBinary := buildNativeVersion(t, dir, "v18.0.1", strings.TrimSpace(string(public)))
	nativeBundle(t, feedDir, key+".key", "v18.0.1", "v18.0.0", "1", newBinary)
	addresses := nativeAddresses(t)
	admin, proxy, tlsAddr := addresses[0], addresses[1], addresses[2]
	data := installNativeFixture(t, dir, old, feed, cert, admin, proxy, tlsAddr)
	console := "https://" + admin
	client := nativeClient(t)
	waitNativeVersion(t, client, console, "v18.0.0", time.Minute)
	nativeLogin(t, client, console)
	nativeJSON(t, client, console, http.MethodPost, "/api/sites", map[string]any{
		"domain": "upgrade.test", "name": "native fixture", "upstream": upstream.URL, "enabled": true,
	}, http.StatusOK)
	checkNativeForward(t, client, proxy)
	requestNativeUpgrade(t, client, console, "v18.0.1")
	waitNativeResult(t, client, console, "v18.0.1", "succeeded", 3*time.Minute)
	waitNativeVersion(t, client, console, "v18.0.1", time.Minute)
	checkNativeForward(t, client, proxy)
	t.Log("Signed update activated and site traffic forwarded on the new version")

	failing := buildFailingNativeVersion(t, dir, filepath.Join(data, "niubwaf.db"))
	nativeBundle(t, feedDir, key+".key", "v18.0.2", "v18.0.1", "2", failing)
	latest.Store("v18.0.2")
	requestNativeUpgrade(t, client, console, "v18.0.2")
	waitNativeResult(t, client, console, "v18.0.2", "rolled_back", 7*time.Minute)
	waitNativeVersion(t, client, console, "v18.0.1", time.Minute)
	checkNativeForward(t, client, proxy)
	if runtime.GOOS == "linux" {
		data = filepath.Join(nativeLinuxDir, ".program-update")
	}
	var preserved []string
	if runtime.GOOS == "linux" {
		// The systemd updater's recovery directory is private to root.
		out := nativeRun(t, "sudo", "-n", "find", data, "-maxdepth", "1", "-name", "failed-*.db", "-print")
		preserved = strings.Fields(out)
	} else {
		preserved, err = filepath.Glob(filepath.Join(data, ".windows-update-*.failed.db"))
	}
	if err != nil || len(preserved) != 1 {
		t.Fatalf("expected one retained failed database, got %v, %v", preserved, err)
	}
	var value string
	if runtime.GOOS == "linux" {
		value = strings.TrimSpace(nativeRun(t, "sudo", "-n", "python3", "-c", `import sqlite3, sys; print(sqlite3.connect(sys.argv[1]).execute('SELECT upstream FROM sites').fetchone()[0])`, preserved[0]))
	} else {
		db, err := sql.Open("sqlite", preserved[0])
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if err := db.QueryRow("SELECT upstream FROM sites").Scan(&value); err != nil {
			t.Fatal(err)
		}
	}
	if value != "fixture-invalid-origin" {
		t.Fatalf("failed candidate's database changes were not retained: %q", value)
	}
	t.Log("Failed activation rolled back the executable and restored the database; the failed database copy retained its writes")
}

func nativeRun(t *testing.T, name string, args ...string) string {
	t.Helper()
	output, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, output)
	}
	return string(output)
}

func nativeAddresses(t *testing.T) [3]string {
	t.Helper()
	var addresses [3]string
	for i := range addresses {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		addresses[i] = l.Addr().String()
	}
	return addresses
}

func nativeFeed(t *testing.T, dir string, handler http.Handler) (string, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	x := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "NiuBWAF native upgrade CI"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	x.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
	der, err := x509.CreateCertificate(rand.Reader, x, x, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "upgrade-ci.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, cert, 0600); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		nativeRun(t, "certutil.exe", "-addstore", "Root", path)
		t.Cleanup(func() { _ = exec.Command("certutil.exe", "-delstore", "Root", fmt.Sprintf("%x", sha1.Sum(der))).Run() })
	}
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL, path
}

func buildNativeVersion(t *testing.T, dir, v, key string) string {
	t.Helper()
	path := filepath.Join(dir, v+".exe")
	nativeRun(t, "go", "build", "-ldflags", "-X main.version="+v+" -X main.programUpdatePublicKey="+key, "-o", path, ".")
	return path
}

func buildFailingNativeVersion(t *testing.T, dir, database string) string {
	t.Helper()
	file, binary := filepath.Join(dir, "candidate.go"), filepath.Join(dir, "bad.exe")
	source := fmt.Sprintf(`package main
import("database/sql"; "fmt"; "os"; _ "modernc.org/sqlite")
func main(){
 if len(os.Args)>1 && os.Args[1]=="-version" { fmt.Println("NiuB WAF v18.0.2"); return }
 db,err:=sql.Open("sqlite",%q)
 if err==nil { _,err=db.Exec("UPDATE sites SET upstream='fixture-invalid-origin'"); _=db.Close() }
 if err!=nil { fmt.Fprintln(os.Stderr,err) }; os.Exit(1)
}`, database)
	if err := os.WriteFile(file, []byte(source), 0600); err != nil {
		t.Fatal(err)
	}
	nativeRun(t, "go", "build", "-o", binary, file)
	return binary
}

func nativeBundle(t *testing.T, dir, key, v, from, sequence, binary string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, v), 0700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(dir, v, "niubwaf-"+v+"-"+runtime.GOOS+"-amd64")
	body, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	var result bytes.Buffer
	if runtime.GOOS == "windows" {
		archive += ".zip"
		writer := zip.NewWriter(&result)
		entry, err := writer.Create("niubwaf.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entry.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
	} else {
		archive += ".tar.gz"
		zipper := gzip.NewWriter(&result)
		writer := tar.NewWriter(zipper)
		if err := writer.WriteHeader(&tar.Header{Name: "niubwaf", Size: int64(len(body)), Mode: 0755}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(body); err != nil {
			t.Fatal(err)
		}
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		if err := zipper.Close(); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(archive, result.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	if err := programupdate.RunPublisher([]string{"-signing-key", key, "-archive", archive, "-version", v, "-hot-upgrade-from", from, "-sequence", sequence}, io.Discard); err != nil {
		t.Fatal(err)
	}
}

func nativeClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, Timeout: 4 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
}

func nativeJSON(t *testing.T, client *http.Client, base, method, path string, value any, expect int) map[string]any {
	t.Helper()
	body, _ := json.Marshal(value)
	req, err := http.NewRequest(method, base+path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Origin", base)
	if method == http.MethodPost && path != "/api/login" {
		csrf := nativeJSON(t, client, base, http.MethodGet, "/api/csrf", nil, 200)
		req.Header.Set("X-NiuB-CSRF", fmt.Sprint(csrf["token"]))
	}
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(res.Body)
	if err != nil || res.StatusCode != expect {
		t.Fatalf("%s %s: HTTP %d %s, %v", method, path, res.StatusCode, data, err)
	}
	var result map[string]any
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	return result
}

func nativeLogin(t *testing.T, client *http.Client, base string) {
	t.Helper()
	nativeJSON(t, client, base, http.MethodPost, "/api/login", map[string]string{"password": nativePassword}, 200)
}

const nativePassword = "upgrade-fixture-39"
const nativeLinuxDir = "/var/lib/niubwaf-ci"

func requestNativeUpgrade(t *testing.T, client *http.Client, base, v string) {
	t.Helper()
	status := nativeJSON(t, client, base, http.MethodPost, "/api/program-update", map[string]string{"source": "github"}, 200)
	if status["version"] != v || status["can_apply"] != true {
		t.Fatalf("unexpected check response: %v", status)
	}
	nativeJSON(t, client, base, http.MethodPost, "/api/program-update", map[string]string{"source": "github", "version": v}, 202)
}

func waitNativeVersion(t *testing.T, client *http.Client, base, v string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		response, err := client.Get(base + "/_niubwaf/health")
		if err == nil {
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err == nil && response.StatusCode == 200 && strings.TrimSpace(string(body)) == v {
				return
			}
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("health did not report %s", v)
}

func waitNativeResult(t *testing.T, client *http.Client, base, v, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last struct{ State, Current string }
	for time.Now().Before(deadline) {
		response, err := client.Get(base + "/api/program-update?source=github&version=" + v)
		if err == nil {
			var reply struct{ State, Current string }
			_ = json.NewDecoder(response.Body).Decode(&reply)
			response.Body.Close()
			if response.StatusCode == 401 {
				nativeLogin(t, client, base)
			}
			if reply.State != "" {
				last = reply
			}
			if last.State == want {
				return
			}
			switch last.State {
			case "succeeded", "rolled_back", "rollback_failed", "failed", "version_mismatch":
				t.Fatalf("upgrade %s finished as %q (current %q), want %q", v, last.State, last.Current, want)
			}
		}
		time.Sleep(2 * time.Second)
	}
	t.Fatalf("upgrade %s state = %q (current %q), want %q", v, last.State, last.Current, want)
}

func checkNativeForward(t *testing.T, client *http.Client, addr string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "upgrade.test"
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || response.StatusCode != 200 || string(body) != "native upgrade fixture" {
		t.Fatalf("unexpected forwarding result: %d %q, %v", response.StatusCode, body, err)
	}
}

func installNativeFixture(t *testing.T, dir, binary, feed, cert, admin, proxy, tlsAddr string) string {
	t.Helper()
	data := filepath.Join(dir, "data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	database := filepath.Join(data, "niubwaf.db")
	t.Setenv("NIUBWAF_ADMIN_PASSWORD", nativePassword)
	st, err := store.Open(database)
	if err != nil {
		t.Fatal(err)
	}
	err = st.SetSettings(map[string]string{"admin_pass": store.HashPass(nativePassword), "must_change_pass": "off"})
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if exec.Command("sc.exe", "query", "NiuBWAF").Run() == nil {
			t.Fatal("fixture requires the NiuBWAF service name to be unused")
		}
		nativeRun(t, binary, "service", "install", "--", "-data", data, "-admin", admin, "-proxy", proxy, "-tls", tlsAddr)
		t.Cleanup(func() {
			if t.Failed() {
				files, _ := filepath.Glob(filepath.Join(data, ".windows-update-*.exe.log"))
				for _, file := range append(files, filepath.Join(data, "windows-service.log")) {
					if body, err := os.ReadFile(file); err == nil {
						t.Logf("%s\n%s", filepath.Base(file), body[max(0, len(body)-7000):])
					}
				}
			}
			_ = exec.Command("sc.exe", "stop", "NiuBWAF").Run()
			_ = exec.Command("sc.exe", "delete", "NiuBWAF").Run()
			_ = exec.Command("schtasks.exe", "/Delete", "/TN", "NiuBWAF-Program-Update", "/F").Run()
		})
		nativeRun(t, "reg.exe", "add", `HKLM\SYSTEM\CurrentControlSet\Services\NiuBWAF`, "/v", "Environment", "/t", "REG_MULTI_SZ", "/d", "NIUBWAF_TEST_RELEASE_FEED="+feed, "/f")
		nativeRun(t, binary, "service", "start")
		return data
	}
	for _, path := range []string{nativeLinuxDir, "/etc/niubwaf", "/etc/systemd/system/niubwaf.service"} {
		if exec.Command("sudo", "-n", "test", "!", "-e", path).Run() != nil {
			t.Fatalf("fixture needs a clean runner: %s already exists", path)
		}
	}
	if err := exec.Command("id", "-u", "niubwaf").Run(); err != nil {
		nativeRun(t, "sudo", "-n", "useradd", "--system", "--no-create-home", "niubwaf")
	}
	installed := filepath.Join(nativeLinuxDir, "niubwaf")
	data = filepath.Join(nativeLinuxDir, "data")
	liveDB := filepath.Join(data, "niubwaf.db")
	nativeRun(t, "sudo", "-n", "install", "-d", "-m", "0755", nativeLinuxDir, "/etc/niubwaf")
	nativeRun(t, "sudo", "-n", "install", "-d", "-o", "niubwaf", "-g", "niubwaf", "-m", "0700", data)
	nativeRun(t, "sudo", "-n", "install", "-o", "niubwaf", "-g", "niubwaf", "-m", "0600", database, liveDB)
	nativeRun(t, "sudo", "-n", "install", "-m", "0755", binary, installed)
	nativeRun(t, "sudo", "-n", "install", "-m", "0644", cert, "/etc/niubwaf/ci-ca.pem")
	unit := fmt.Sprintf("[Service]\nUser=niubwaf\nWorkingDirectory=%s\nEnvironment=SSL_CERT_FILE=/etc/niubwaf/ci-ca.pem\nEnvironment=NIUBWAF_TEST_RELEASE_FEED=%s\nExecStart=%s -hot-upgrade -data %s -admin %s -proxy %s -tls %s\nExecReload=/bin/kill -HUP $MAINPID\n", nativeLinuxDir, feed, installed, data, admin, proxy, tlsAddr)
	config := fmt.Sprintf("NIUBWAF_TEST_RELEASE_FEED=%s\nSSL_CERT_FILE=/etc/niubwaf/ci-ca.pem\nNIUB_UPDATE_BINARY=%s\nNIUB_UPDATE_DB=%s\nNIUB_UPDATE_CONSOLE=https://%s\nNIUB_UPDATE_PROXY_HTTP=http://%s\nNIUB_UPDATE_PROXY_HTTPS=https://%s\n", feed, installed, liveDB, admin, proxy, tlsAddr)
	for destination, body := range map[string]string{"/etc/systemd/system/niubwaf.service": unit, "/etc/niubwaf/program-update.conf": config} {
		local := filepath.Join(dir, filepath.Base(destination))
		if err := os.WriteFile(local, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		nativeRun(t, "sudo", "-n", "install", "-m", "0644", local, destination)
	}
	t.Cleanup(func() {
		if t.Failed() {
			body, _ := exec.Command("sudo", "-n", "journalctl", "-u", "niubwaf.service", "-u", "niubwaf-program-update@*", "-u", "niubwaf-program-update-recover.service", "--no-pager", "-n", "90").CombinedOutput()
			t.Logf("systemd fixture logs:\n%s", body)
			dispatch, _ := exec.Command("sudo", "-n", "journalctl", "-u", "niubwaf-program-update-dispatch.service", "--no-pager", "-n", "12").CombinedOutput()
			t.Logf("systemd dispatcher logs:\n%s", dispatch)
		}
		_ = exec.Command("sudo", "-n", "systemctl", "stop", "niubwaf-program-update-dispatch.timer", "niubwaf.service").Run()
	})
	nativeRun(t, "sudo", "-n", "systemctl", "daemon-reload")
	nativeRun(t, "sudo", "-n", "env", "NIUB_UPDATE_BINARY="+installed, installed, "program-update", "--setup-console")
	nativeRun(t, "sudo", "-n", "systemctl", "start", "niubwaf.service")
	return data
}
