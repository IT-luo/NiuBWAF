package engine

import (
	"crypto/sha256"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"
)

const crsRuleGlob = "@owasp_crs_lts/*.conf"

// Coraza resolves individual Includes with native separators. The embedded
// filesystem follows io/fs and expects slash-separated paths on Windows too.
type embeddedRuleFS struct{ fs.FS }

func (root embeddedRuleFS) Open(name string) (fs.File, error) {
	return root.FS.Open(filepath.ToSlash(name))
}

func (root embeddedRuleFS) Glob(pattern string) ([]string, error) {
	return fs.Glob(root.FS, filepath.ToSlash(pattern))
}

// Coraza 3.8.1 also enables a literal-equality fast path with prefiltering.
// Limit prefiltering to reviewed rule files that do not use that fast path.
// If a bundled file changes, it keeps the default regular expression behavior.
// Recheck the selected rules when upgrading the Coraza operator implementation.
var crsPrefilterChecksums = map[string]string{
	"@owasp_crs_lts/REQUEST-921-PROTOCOL-ATTACK.conf":                     "7a44bab3242eda274ce9d6b443fa46971421b9b2033c7fd6ca720d0dd33cea33",
	"@owasp_crs_lts/REQUEST-930-APPLICATION-ATTACK-LFI.conf":              "bb0348734dde6767cc13aee391de1b5b6cf1d7fbf40f0344924f078808a3e00e",
	"@owasp_crs_lts/REQUEST-931-APPLICATION-ATTACK-RFI.conf":              "89ba4c937aa0627fe93c7704cb7341a3d312a904fc1893969205317a15095f4d",
	"@owasp_crs_lts/REQUEST-932-APPLICATION-ATTACK-RCE.conf":              "6050405afa961c4dfff70e0924c541fc639ae5f21988f278bcec70008272993f",
	"@owasp_crs_lts/REQUEST-933-APPLICATION-ATTACK-PHP.conf":              "07823a4d83941821f5aaae9ccb00e8a5cd5b14a4a535e6e3cd0bedd44978e88a",
	"@owasp_crs_lts/REQUEST-934-APPLICATION-ATTACK-GENERIC.conf":          "da014fb55cc6269ce05d496888c0ecf88ec2490a117566fa358f6a43f1dfba18",
	"@owasp_crs_lts/REQUEST-941-APPLICATION-ATTACK-XSS.conf":              "d878af85d93c09dcf04dafe2e1e3d631755b4c3c577e04a49905e6c7c26cfcb4",
	"@owasp_crs_lts/REQUEST-942-APPLICATION-ATTACK-SQLI.conf":             "9aabe044b56650c068772afd5f2deee6e1495dc6f1cfbfc79c9703384c11fade",
	"@owasp_crs_lts/REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf": "db1a3b951871f1016495818711793511540fbd1e811a49abd7bf730548135ee3",
	"@owasp_crs_lts/REQUEST-944-APPLICATION-ATTACK-JAVA.conf":             "c5863115da53c4e6d70703949bb1a08f19300294b208f44f933a57168e2e2e1c",
}

var crsIncludeDirectives = scopedCRSIncludes(ruleFiles, crsPrefilterChecksums)

func scopedCRSIncludes(root fs.FS, checksums map[string]string) string {
	const defaultInclude = "Include " + crsRuleGlob + "\n"
	files, err := fs.Glob(root, crsRuleGlob)
	// Coraza 3.8 permits 100 Include directives. Two load its base config
	// and the CRS setup before this list.
	if err != nil || len(files) == 0 || len(files) > 98 {
		return defaultInclude
	}
	var directives strings.Builder
	enabled := false
	for _, name := range files {
		var prefilter bool
		if checksum, ok := checksums[name]; ok {
			data, err := fs.ReadFile(root, name)
			prefilter = err == nil && fmt.Sprintf("%x", sha256.Sum256(data)) == checksum
		}
		if prefilter {
			enabled = true
			directives.WriteString("SecRxPreFilter On\n")
		}
		directives.WriteString("Include " + name + "\n")
		if prefilter {
			directives.WriteString("SecRxPreFilter Off\n")
		}
	}
	if !enabled {
		return defaultInclude
	}
	return directives.String()
}
