package programupdate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/url"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

var dispatchAttempt = regexp.MustCompile(`^[a-f0-9]{16}$`)

func queuedConsoleUnit(raw string, now time.Time) string {
	var job struct {
		Source, Version, Digest, State, Attempt string
		QueuedAt                                time.Time
	}
	if json.Unmarshal([]byte(raw), &job) != nil || job.State != "queued" ||
		!ValidSource(job.Source) || !ValidVersion(job.Version) || !ValidDigest(job.Digest) ||
		!dispatchAttempt.MatchString(job.Attempt) {
		return ""
	}
	age := now.Sub(job.QueuedAt)
	// The console treats an unstarted attempt as failed after 45 seconds.
	// Leave margin for a slow systemd start rather than dispatching expired work.
	if age < -time.Second || age >= 40*time.Second {
		return ""
	}
	return "niubwaf-program-update@" + job.Source + "-" + job.Version + "-" + job.Digest + "_" + job.Attempt + ".service"
}

// DispatchConsoleJob only starts the existing verifier unit. That unit
// independently verifies the requested version and digest against the official
// signature before replacing the executable.
func DispatchConsoleJob(path string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	return dispatchConsoleJob(ctx, path, func(ctx context.Context, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, "/usr/bin/systemctl", args...).Output()
	})
}

func dispatchConsoleJob(ctx context.Context, path string, systemctl func(context.Context, ...string) ([]byte, error)) error {
	if path == "" {
		path = "/opt/niubwaf/data/niubwaf.db"
	}
	if !filepath.IsAbs(path) {
		return errors.New("update database path must be absolute")
	}
	uriPath := filepath.ToSlash(path)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	address := url.URL{Scheme: "file", Path: uriPath, RawQuery: "mode=ro"}
	db, err := sql.Open("sqlite", address.String())
	if err != nil {
		return err
	}
	defer db.Close()
	var raw string
	err = db.QueryRowContext(ctx, `SELECT substr(value,1,4097) FROM settings WHERE key='program_update_internal_job'`).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(raw) > 4096 {
		return nil
	}
	unit := queuedConsoleUnit(raw, time.Now())
	if unit == "" {
		return nil
	}
	// Failed and completed attempts must remain observable by the console.
	state, err := systemctl(ctx, "show", "-p", "ActiveState", "--value", "--", unit)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(state)) != "inactive" {
		return nil
	}
	_, err = systemctl(ctx, "--no-block", "start", "--", unit)
	return err
}
