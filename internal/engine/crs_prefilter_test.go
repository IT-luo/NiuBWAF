package engine

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

func TestCRSPrefilterScope(t *testing.T) {
	const first = "@owasp_crs_lts/REQUEST-100.conf"
	const second = "@owasp_crs_lts/REQUEST-200.conf"
	const last = "@owasp_crs_lts/RESPONSE-300.conf"
	files := fstest.MapFS{
		first:  {Data: []byte("reviewed rule file")},
		second: {Data: []byte("updated rule file")},
		last:   {Data: []byte("unreviewed rule file")},
	}
	checksums := map[string]string{
		first:  fmt.Sprintf("%x", sha256.Sum256(files[first].Data)),
		second: fmt.Sprintf("%x", sha256.Sum256([]byte("previous rule file"))),
	}
	want := "SecRxPreFilter On\nInclude " + first + "\nSecRxPreFilter Off\nInclude " + second + "\nInclude " + last + "\n"
	if got := scopedCRSIncludes(files, checksums); got != want {
		t.Fatalf("unexpected include directives:\n%s", got)
	}
	if got := scopedCRSIncludes(fstest.MapFS{}, checksums); got != "Include @owasp_crs_lts/*.conf\n" {
		t.Fatalf("empty rule FS must preserve Coraza include handling: %q", got)
	}
	if got := scopedCRSIncludes(files, map[string]string{second: checksums[second]}); got != "Include @owasp_crs_lts/*.conf\n" {
		t.Fatalf("changed rule files must preserve Coraza include handling: %q", got)
	}
	for i := 0; i < 100; i++ {
		files[fmt.Sprintf("@owasp_crs_lts/EXTRA-%03d.conf", i)] = &fstest.MapFile{Data: []byte("extra rule file")}
	}
	if got := scopedCRSIncludes(files, checksums); got != "Include @owasp_crs_lts/*.conf\n" {
		t.Fatalf("large rule sets must stay under Coraza's include limit: %q", got)
	}
}

func TestCRSPrefilterChecksumsMatchBundledFiles(t *testing.T) {
	for name, checksum := range crsPrefilterChecksums {
		data, err := fs.ReadFile(ruleFiles, name)
		if err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != checksum {
			t.Errorf("%s checksum changed; review the file before prefiltering", name)
		}
		if !strings.Contains(crsIncludeDirectives, "SecRxPreFilter On\nInclude "+name+"\nSecRxPreFilter Off\n") {
			t.Errorf("%s is not in the prefilter scope", name)
		}
	}
}
