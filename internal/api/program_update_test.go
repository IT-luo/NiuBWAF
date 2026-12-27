package api

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/programupdate"
)

func TestWindowsProgramUpdateRequiresNativeServiceForInstall(t *testing.T) {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		t.Skip("Windows x64 update capabilities")
	}
	a := fullTestAPI(t)
	const publicKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	handler := a.ProgramUpdateHandler("v1.5.4", false, publicKey, nil)
	for _, asService := range []bool{false, true} {
		if asService {
			a.StartWindowsUpdate = func(_, _, _, _ string) error { return nil }
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/program-update", nil))
		var result struct {
			CanCheck        bool   `json:"can_check"`
			CanInstall      bool   `json:"can_install"`
			RestartRequired bool   `json:"restart_required"`
			Reason          string `json:"reason"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if rec.Code != 200 || !result.CanCheck || result.CanInstall != asService || !result.RestartRequired {
			t.Fatalf("native service=%v: status %d, response %s", asService, rec.Code, rec.Body)
		}
		if !asService && !strings.Contains(result.Reason, "service install") {
			t.Fatalf("missing native service setup hint: %s", rec.Body)
		}
	}
}

func TestProgramUpdateReinstallInstance(t *testing.T) {
	template, err := os.ReadFile("../../deploy/niubwaf-program-update@.service")
	if err != nil {
		t.Fatal(err)
	}
	base := programUpdateJob{Source: "github", Version: "v1.6.0", Digest: strings.Repeat("a", 64)}
	previous := base.unit()
	for range 2 {
		job := base
		if err := job.prepareUnit(string(template), nil); err != nil {
			t.Fatal(err)
		}
		if !updateAttemptPattern.MatchString(job.Attempt) || job.unit() == previous {
			t.Fatalf("reused instance %s", job.unit())
		}
		body, err := json.Marshal(job)
		var observed programUpdateJob
		if err != nil || json.Unmarshal(body, &observed) != nil || observed.unit() != job.unit() {
			t.Fatal("audit lost the submitted instance")
		}
		previous = job.unit()
	}
	for _, state := range []string{"inactive", "failed", "activating", "active", "deactivating", "unknown"} {
		job := base
		err := job.prepareUnit("legacy", func(unit string) (string, error) {
			if unit != base.unit() {
				t.Fatal("legacy unit name changed")
			}
			return state, nil
		})
		if (err == nil) != (state == "inactive" || state == "failed") || job.Attempt != "" {
			t.Fatalf("legacy state %s: %v, attempt %q", state, err, job.Attempt)
		}
	}
}

func TestProgramUpdateJobState(t *testing.T) {
	const old, target = "v1.5.0", "v1.6.0"
	for _, tc := range []struct{ properties, running, want string }{
		{"ActiveState=inactive", old, "pending"},
		{"ActiveState=activating", target, "running"},
		{"ActiveState=active\nResult=success\nExecMainCode=1\nExecMainStatus=0", target, "succeeded"},
		{"ActiveState=active\nResult=success\nExecMainCode=1\nExecMainStatus=0", old, "failed"},
		{"ActiveState=failed\nExecMainCode=1\nExecMainStatus=20", old, "rolled_back"},
		{"ActiveState=failed\nExecMainCode=1\nExecMainStatus=21", old, "rollback_failed"},
		{"ActiveState=failed\nExecMainCode=2\nExecMainStatus=20", old, "failed"},
	} {
		if got := programUpdateJobState(tc.properties, tc.running, target); got != tc.want {
			t.Errorf("job state = %q, want %q for %q with running version %s", got, tc.want, tc.properties, tc.running)
		}
	}
}

func TestProgramUpdatePersistsVerifiedFloorAndAuditsJob(t *testing.T) {
	a := fullTestAPI(t)
	a.DataDir = t.TempDir()
	another := &API{DataDir: a.DataDir, Store: a.Store}
	floor := programupdate.AvailableRelease{Version: "v1.6.0", Digest: strings.Repeat("a", 64), Sequence: 2}
	if err := a.rememberProgramUpdate(floor); err != nil {
		t.Fatal(err)
	}
	older := floor
	older.Version, older.Sequence = "v1.5.1", 1
	if err := another.rememberProgramUpdate(older); err == nil {
		t.Fatal("accepted an older verified release from another handler")
	}

	lock, err := a.programUpdateLock()
	if err != nil {
		t.Fatal(err)
	}
	if other, err := another.programUpdateLock(); err == nil {
		other.Close()
		lock.Close()
		t.Fatal("accepted a second concurrent program update")
	}
	lock.Close()

	job := programUpdateJob{Source: "gitee", Version: floor.Version, Digest: floor.Digest,
		Account: "release-admin", State: "queued", QueuedAt: time.Now()}
	if err := a.saveProgramUpdateJob(job, "提交程序升级"); err != nil {
		t.Fatal(err)
	}
	if read, err := another.programUpdateJob(); err != nil || read.Account != job.Account || read.Digest != job.Digest {
		t.Fatalf("shared job = %+v, %v", read, err)
	}
	job.State = "rolled_back"
	if err := another.saveProgramUpdateJob(job, "程序升级结果"); err != nil {
		t.Fatal(err)
	}
	list, err := a.Store.ListAudit(10)
	if err != nil {
		t.Fatal(err)
	}
	matched := 0
	for _, entry := range list {
		if entry.User == job.Account && (entry.Detail == "gitee v1.6.0 queued" || entry.Detail == "gitee v1.6.0 rolled_back") {
			matched++
		}
	}
	if matched != 2 {
		t.Fatalf("want both audit records, got %+v", list)
	}
}

func TestProgramUpdateStatusKeepsSuccessfulResult(t *testing.T) {
	a := fullTestAPI(t)
	const version = "v1.6.0"
	for _, tc := range []struct {
		current, state string
		age            time.Duration
	}{
		{version, "succeeded", 0},
		{"v1.5.0", "verifying", 0},
		{"v1.5.0", "version_mismatch", programUpdateObservationLimit + time.Minute},
	} {
		job := programUpdateJob{Source: "gitee", Version: version, State: "succeeded", Account: "release-admin", QueuedAt: time.Now().Add(-tc.age)}
		if err := a.saveProgramUpdateJob(job, "程序升级结果"); err != nil {
			t.Fatal(err)
		}
		handler := a.ProgramUpdateHandler(tc.current, false, "", nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/program-update", nil))
		var response struct {
			Pending    *programUpdateResult `json:"pending"`
			LastResult *programUpdateResult `json:"last_result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		result := response.LastResult
		if tc.state == "verifying" {
			result = response.Pending
		}
		if result == nil || result.Version != version || result.State != tc.state || strings.Contains(rec.Body.String(), job.Account) {
			t.Fatalf("unexpected %s overview: %s", tc.state, rec.Body)
		}
		poll := httptest.NewRecorder()
		handler.ServeHTTP(poll, httptest.NewRequest("GET", "/api/program-update?source=gitee&version="+version, nil))
		var running map[string]string
		if err := json.Unmarshal(poll.Body.Bytes(), &running); err != nil || running["state"] != tc.state || running["current"] != tc.current {
			t.Fatalf("unexpected %s result: %s (%v)", tc.state, poll.Body, err)
		}
	}
}

func TestProgramUpdateReportsActiveJobAndObservationWindow(t *testing.T) {
	a := fullTestAPI(t)
	handler := a.ProgramUpdateHandler("v1.5.0", false, "", nil)
	job := programUpdateJob{Source: "github", Version: "v1.6.0", Account: "release-admin",
		State: "queued", QueuedAt: time.Now().Add(-18 * time.Minute)}
	for _, state := range []string{"queued", "rolled_back", "failed", "rollback_failed"} {
		job.State = state
		if err := a.saveProgramUpdateJob(job, "程序升级结果"); err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/program-update", nil))
		var response struct {
			ObservationSeconds int                  `json:"observation_seconds"`
			Pending            *programUpdateResult `json:"pending"`
			LastResult         *programUpdateResult `json:"last_result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		if response.ObservationSeconds != int(programUpdateObservationLimit/time.Second) || strings.Contains(rec.Body.String(), job.Account) {
			t.Fatalf("unexpected status: %s", rec.Body)
		}
		if state == "queued" {
			if response.Pending == nil || response.Pending.Version != job.Version || response.Pending.Source != job.Source || response.LastResult != nil {
				t.Fatalf("missing ongoing job: %s", rec.Body)
			}
		} else if response.Pending != nil || response.LastResult == nil || response.LastResult.State != state {
			t.Fatalf("missing final result: %s", rec.Body)
		}
	}
	if err := a.Store.SetSetting(programUpdateJobSetting, "{"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest("GET", "/api/program-update", nil))
	if rec.Code != 503 {
		t.Fatalf("unreadable job reported as idle: %d %s", rec.Code, rec.Body)
	}
}
