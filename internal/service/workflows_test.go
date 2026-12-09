package service

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"niubwaf/internal/store"
)

func TestLoadReportRequiresCompleteStats(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "report.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(db.Close)
	if report, err := LoadReport(db); err != nil || report == nil {
		t.Fatalf("fresh database: report=%v err=%v", report, err)
	}
	if err := db.DB.Close(); err != nil {
		t.Fatal(err)
	}
	if report, err := LoadReport(db); report != nil || !errors.Is(err, ErrIncompleteStats) {
		t.Fatalf("closed database: report=%v err=%v", report, err)
	}
}

type importProbe struct {
	events                []string
	commitErr, publishErr error
	changed               bool
}

func (p *importProbe) ApplyConfigImport(_ *store.ConfigPackage, mode string, _ store.ConfigApplyExpectation) (*store.ConfigImportPreview, error) {
	p.events = append(p.events, "commit")
	return &store.ConfigImportPreview{Mode: mode, ReputationChanged: p.changed, Stats: map[string]store.ConfigChangeStats{"sites": {Delete: 2}}}, p.commitErr
}

func (p *importProbe) ApplyConfig() error {
	p.events = append(p.events, "publish")
	return p.publishErr
}

func (p *importProbe) RefreshReputation() {
	p.events = append(p.events, "refresh")
}

func TestImportCommitAuditPublishOrder(t *testing.T) {
	const audit = "mode=replace deletes=2 diff=0"
	publishErr := errors.New("publish failed")
	for _, tc := range []struct {
		name    string
		probe   importProbe
		want    string
		wantErr error
	}{
		{"rejected", importProbe{commitErr: store.ErrConfigConflict}, "commit", store.ErrConfigConflict},
		{"saved", importProbe{changed: true, publishErr: publishErr}, "commit/" + audit + "/publish", publishErr},
		{"published", importProbe{}, "commit/" + audit + "/publish", nil},
		{"reputation", importProbe{changed: true}, "commit/" + audit + "/publish/refresh", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &tc.probe
			s := ConfigImporter{Store: p, Runtime: p}
			preview, err := s.Apply(&store.ConfigPackage{}, "replace", store.ConfigApplyExpectation{}, func(detail string) { p.events = append(p.events, detail) })
			if err != tc.wantErr || (preview != nil) != (p.commitErr == nil) || strings.Join(p.events, "/") != tc.want {
				t.Fatalf("preview=%v error=%v events=%v", preview, err, p.events)
			}
		})
	}
}

type maintenanceProbe struct {
	setting   string
	days      int
	backupErr error
}

func (p *maintenanceProbe) GetSetting(string) string                { return p.setting }
func (p *maintenanceProbe) CleanupLogs(days int) error              { p.days = days; return nil }
func (p *maintenanceProbe) CreateBackup(dir string) (string, error) { return dir, p.backupErr }

func TestCleanupRetention(t *testing.T) {
	for setting, want := range map[string]int{"": 30, "invalid": 30, "7": 7, "0": 0, "-1": 0} {
		p := &maintenanceProbe{setting: setting}
		if err := (Maintenance{Store: p}).CleanupLogs(); err != nil || p.days != want {
			t.Fatalf("setting=%q days=%d err=%v", setting, p.days, err)
		}
	}
}

func TestBackupInspectorCannotMaskResult(t *testing.T) {
	for _, backupErr := range []error{nil, errors.New("backup failed")} {
		calls := 0
		s := Maintenance{Store: &maintenanceProbe{backupErr: backupErr}, BackupDir: "snapshots", RecordBackupResult: func(name string, err error) error {
			calls++
			if name != "snapshots" || err != backupErr {
				t.Fatalf("recorded %q, %v", name, err)
			}
			return errors.New("record failed")
		}}
		if name, err := s.Backup(); name != "snapshots" || err != backupErr || calls != 1 {
			t.Fatalf("backup returned %q, %v; calls=%d", name, err, calls)
		}
	}
}
