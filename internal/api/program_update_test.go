package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"niubwaf/internal/programupdate"
)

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
	job := programUpdateJob{Version: version, State: "succeeded", Account: "release-admin"}
	if err := a.saveProgramUpdateJob(job, "程序升级结果"); err != nil {
		t.Fatal(err)
	}

	for _, current := range []string{version, "v1.5.0"} {
		rec := httptest.NewRecorder()
		a.ProgramUpdateHandler(current, false).ServeHTTP(rec, httptest.NewRequest("GET", "/api/program-update", nil))
		var response struct {
			LastResult *programUpdateResult `json:"last_result"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		want := current == version
		if (response.LastResult != nil) != want {
			t.Fatalf("current = %s, last result = %+v", current, response.LastResult)
		}
		if want && (response.LastResult.Version != version || response.LastResult.State != "succeeded") {
			t.Fatalf("unexpected last result: %+v", response.LastResult)
		}
		if strings.Contains(rec.Body.String(), job.Account) {
			t.Fatal("job account leaked through update status")
		}
	}
}
