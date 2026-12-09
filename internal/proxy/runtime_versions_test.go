package proxy

import (
	"testing"

	"niubwaf/internal/store"
)

func TestRuntimeVersionRestartRollback(t *testing.T) {
	firstHash := store.HashPass("first")
	p := newSecurityTestProxy(t, store.Site{Domain: "history.test", Upstream: "http://localhost", AuthPass: firstHash}, map[string]string{"block_page": "original"})
	first := p.ConfigStatus()
	var dbPath string
	if err := p.Store.DB.QueryRow(`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&dbPath); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetRuntimeProgramVersion("v1.5.1")
	worker := &Proxy{Store: st, Engine: p.Engine, Limiter: NewLimiter()}
	if err = worker.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	if got := worker.ConfigStatus(); got.Version != first.Version || !got.PublishedAt.Equal(first.PublishedAt) {
		t.Fatalf("restart: %+v", got)
	}
	if _, err = st.DB.Exec(`UPDATE sites SET auth_pass='second'`); err != nil {
		t.Fatal(err)
	}
	if err = worker.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	second := worker.ConfigStatus().Version
	if second != first.Version+1 || worker.ConfigStatus().ProgramVersion != "v1.5.1" {
		t.Fatal("credential-only publication lost")
	}
	if err = st.SetSettings(map[string]string{"block_page": "pending", "outside_scope": "keep"}); err != nil {
		t.Fatal(err)
	}
	if _, err = st.DB.Exec(`CREATE TRIGGER deny_audit BEFORE INSERT ON audit_logs BEGIN SELECT raise(ABORT,'fixture'); END`); err != nil {
		t.Fatal(err)
	}
	if err = worker.RollbackRuntime(first.Version, "fixture"); err == nil {
		t.Fatal("audit failure committed")
	}
	var password string
	if err = st.DB.QueryRow(`SELECT auth_pass FROM sites`).Scan(&password); err != nil || password != "second" || worker.ConfigStatus().Version != second {
		t.Fatal("partial restore", err)
	}
	if _, err = st.DB.Exec(`DROP TRIGGER deny_audit`); err != nil {
		t.Fatal(err)
	}
	if err = worker.RollbackRuntime(first.Version, "fixture"); err != nil {
		t.Fatal(err)
	}
	if worker.sites["history.test"].AuthPass != firstHash || st.GetSetting("block_page") != "original" || st.GetSetting("outside_scope") != "keep" {
		t.Fatal("restore scope")
	}
	if err = worker.RollbackRuntime(first.Version, "fixture"); err != nil {
		t.Fatal(err)
	}
	if err = p.ApplyConfig(); err != nil {
		t.Fatal(err)
	}
	versions, err := st.RuntimeVersions()
	if err != nil || len(versions) != 2 || p.ConfigStatus().Version != first.Version || worker.ConfigStatus().Version != first.Version {
		t.Fatal("duplicate or stale version", versions, err)
	}
	if versions[0].ProgramVersion != "v1.5.1" || versions[1].ProgramVersion != "" || worker.ConfigStatus().ProgramVersion != "" {
		t.Fatal("history source metadata changed during rollback")
	}
	var count int
	if err = st.DB.QueryRow(`SELECT count(*) FROM audit_logs WHERE user='fixture' AND action='回滚代理配置'`).Scan(&count); err != nil || count != 2 {
		t.Fatal("audit", count, err)
	}
}
