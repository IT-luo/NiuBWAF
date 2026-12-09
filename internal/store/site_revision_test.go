package store

import (
	"database/sql"
	"errors"
	"testing"
)

func TestSiteRevisionAtomicWriters(t *testing.T) {
	s := openHardening(t)
	site := Site{Name: "old", Domain: "site.example", Upstream: "http://localhost"}
	if err := s.CreateSite(&site); err != nil {
		t.Fatal(err)
	}
	start := make(chan struct{})
	results := make(chan error, 2)
	for _, name := range []string{"first", "second"} {
		go func(name string) {
			edit := site
			edit.Name = name
			<-start
			_, err := s.UpdateSiteIfRevision(&edit, false, true, &site, site.Revision)
			results <- err
		}(name)
	}
	close(start)
	wins := 0
	for range 2 {
		if err := <-results; err == nil {
			wins++
		} else if !errors.Is(err, sql.ErrNoRows) {
			t.Fatal(err)
		}
	}
	current, err := s.GetSite(site.ID)
	if err != nil || wins != 1 || current.Revision != site.Revision+1 {
		t.Fatalf("wins=%d, read error=%v", wins, err)
	}
	// Config sync writes directly to the table.
	if _, err := s.DB.Exec(`UPDATE sites SET cc_rate=10 WHERE id=?`, site.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateSiteIfRevision(current, true, false, nil, current.Revision); !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("stale replacement after direct write: %v", err)
	}
}
