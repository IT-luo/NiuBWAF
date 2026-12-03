package geodata

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRetentionPreservesSelectedAndRollbackVersions(t *testing.T) {
	root := t.TempDir()
	active, rollback, obsolete := "2026-10", "2026-09", "2026-12"
	for _, name := range []string{active, rollback, obsolete, ".pending-dbip-crash"} {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, databases[0].name()), []byte("managed fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "active"), []byte(active+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "unrelated"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := pruneDBIP(root, obsolete, true); err != nil {
		t.Fatal(err)
	}
	checkRetainedFiles(t, root, []string{active, rollback, obsolete, "unrelated"}, []string{".pending-dbip-crash"})
	if err := rememberRollback(root, rollback); err != nil {
		t.Fatal(err)
	}
	if err := pruneDBIP(root, "2027-01", true); err != nil {
		t.Fatal(err)
	}
	checkRetainedFiles(t, root, []string{active, rollback, "unrelated"}, []string{obsolete})
	if err := pruneDBIP(root, rollback, false); err != nil {
		t.Fatal(err)
	}
	checkRetainedFiles(t, root, []string{active, rollback, "unrelated"}, []string{obsolete, ".pending-dbip-crash"})

	xdbRoot := t.TempDir()
	active, rollback, obsolete = strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)
	for _, name := range []string{active + ".xdb", rollback + ".xdb", obsolete + ".xdb", ".pending-xdb-crash"} {
		if err := os.WriteFile(filepath.Join(xdbRoot, name), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := selectXDB(xdbRoot, xdbRelease{digest: active, sequence: 1}); err != nil {
		t.Fatal(err)
	}
	if err := pruneXDB(xdbRoot, obsolete, true); err != nil {
		t.Fatal(err)
	}
	checkRetainedFiles(t, xdbRoot, []string{active + ".xdb", rollback + ".xdb", obsolete + ".xdb"}, []string{".pending-xdb-crash"})
	if err := pruneXDB(xdbRoot, rollback, false); err != nil {
		t.Fatal(err)
	}
	checkRetainedFiles(t, xdbRoot, []string{active + ".xdb", rollback + ".xdb"}, []string{obsolete + ".xdb", ".pending-xdb-crash"})
}

func checkRetainedFiles(t *testing.T, root string, kept, pruned []string) {
	t.Helper()
	for _, name := range kept {
		if _, err := os.Stat(filepath.Join(root, name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	for _, name := range pruned {
		if _, err := os.Stat(filepath.Join(root, name)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("did not prune %s: %v", name, err)
		}
	}
}

func TestUpdateLockSerializesWriters(t *testing.T) {
	root := t.TempDir()
	first, err := lockUpdate(root)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if second, err := lockUpdate(root); !errors.Is(err, ErrBusy) {
		if second != nil {
			second.Close()
		}
		t.Fatalf("concurrent updater got %v", err)
	}
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}
	second, err := lockUpdate(root)
	if err != nil {
		t.Fatal(err)
	}
	second.Close()
}
