package main

import (
	"path/filepath"
	"testing"
	"time"

	"niubwaf/internal/store"
)

func TestWindowsConsoleUpgradeHandoff(t *testing.T) {
	t.Setenv("NIUBWAF_ADMIN_PASSWORD", store.RandToken()+"A1")
	path := filepath.Join(t.TempDir(), "waf.db")
	open := func() *store.Store {
		st, err := store.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(st.Close)
		return st
	}
	st := open()
	first, err := windowsConsoleScope(st, false)
	if err != nil || first == "" {
		t.Fatal("initial scope", err)
	}
	token := store.RandToken()
	session := store.ConsoleSession{Username: "admin", Role: "admin", CSRF: store.RandToken(), MustChange: st.GetSetting("must_change_pass") == "on", Expires: time.Now().Add(time.Minute)}
	if err := st.SaveConsoleSession(first, token, session, st.GetSetting("admin_pass")); err != nil {
		t.Fatal(err)
	}
	st.Close()
	next := open()
	scope, err := windowsConsoleScope(next, true)
	if err != nil || scope != first {
		t.Fatal("upgrade scope", err)
	}
	if got, err := next.ConsoleSession(scope, token); err != nil || got.CSRF != session.CSRF {
		t.Fatal("session lost during upgrade", err)
	}
	cold, err := windowsConsoleScope(next, false)
	if err != nil || cold == scope {
		t.Fatal("ordinary restart must rotate scope", err)
	}
	if _, err := next.ConsoleSession(cold, token); err == nil {
		t.Fatal("ordinary restart accepted old login")
	}
}
