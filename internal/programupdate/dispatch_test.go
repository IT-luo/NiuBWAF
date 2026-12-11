package programupdate

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestQueuedConsoleUnit(t *testing.T) {
	now := time.Date(2026, 12, 10, 1, 0, 0, 0, time.UTC)
	digest := strings.Repeat("a", 64)
	valid := map[string]any{"Source": "github", "Version": "v1.5.2", "Digest": digest,
		"State": "queued", "Attempt": "1234567890abcdef", "QueuedAt": now.Add(-5 * time.Second)}
	raw, _ := json.Marshal(valid)
	expected := "niubwaf-program-update@github-v1.5.2-" + digest + "_1234567890abcdef.service"
	if got := queuedConsoleUnit(string(raw), now); got != expected {
		t.Fatalf("unit = %q", got)
	}
	for name, bad := range map[string]any{"Source": "custom", "Version": "-extra", "Digest": "x", "Attempt": "../../root", "State": "succeeded", "QueuedAt": now.Add(-40 * time.Second)} {
		original := valid[name]
		valid[name] = bad
		raw, _ := json.Marshal(valid)
		if got := queuedConsoleUnit(string(raw), now); got != "" {
			t.Fatalf("%s produced %q", name, got)
		}
		valid[name] = original
	}
}

func TestDispatchConsoleJobStartsOnlyQueuedInactiveUnit(t *testing.T) {
	file := filepath.Join(t.TempDir(), "fixture.db")
	db, err := sql.Open("sqlite", file)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err = db.Exec("CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT)"); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"Source": "github", "Version": "v1.5.2", "Digest": strings.Repeat("a", 64),
		"State": "queued", "Attempt": "1234567890abcdef", "QueuedAt": time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = db.Exec("INSERT INTO settings(key,value) VALUES('program_update_internal_job',?)", string(raw)); err != nil {
		t.Fatal(err)
	}
	state := "inactive"
	var starts int
	run := func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "show" {
			return []byte(state), nil
		}
		if len(args) != 4 || args[0] != "--no-block" || args[1] != "start" || args[2] != "--" || !strings.HasSuffix(args[3], "_1234567890abcdef.service") {
			t.Fatalf("unexpected command %v", args)
		}
		starts++
		return nil, nil
	}
	if err = dispatchConsoleJob(t.Context(), file, run); err != nil {
		t.Fatal(err)
	}
	state = "failed"
	if err = dispatchConsoleJob(t.Context(), file, run); err != nil {
		t.Fatal(err)
	}
	if starts != 1 {
		t.Fatalf("unit started %d times", starts)
	}
}
