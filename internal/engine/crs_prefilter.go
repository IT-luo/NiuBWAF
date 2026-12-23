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

// Coraza also enables a literal-equality fast path with prefiltering.
// Limit prefiltering to reviewed rule files that do not use that fast path.
// The application-attack files here account for much of the regex work on
// ordinary JSON fields. Coraza still evaluates the full regex on candidates.
// If a bundled file changes, it keeps the default regular expression behavior.
// Recheck the selected rules when upgrading the Coraza operator implementation.
var crsPrefilterChecksums = map[string]string{
	"@owasp_crs_lts/REQUEST-932-APPLICATION-ATTACK-RCE.conf":              "b485d53810f656c17b267b020756201a479f56d86d37b9dd61f295cef6d0a8f7",
	"@owasp_crs_lts/REQUEST-933-APPLICATION-ATTACK-PHP.conf":              "7f4067ccbf8820f7e35cb9fd9dfc6e623644cc5e9c74483fcdc5b03fe3f4e591",
	"@owasp_crs_lts/REQUEST-941-APPLICATION-ATTACK-XSS.conf":              "b40c5483ac06a23eb4414d88e9324a07030c470a72ae6e0feaafe7dd13e680c6",
	"@owasp_crs_lts/REQUEST-942-APPLICATION-ATTACK-SQLI.conf":             "96d6c6329670a959fed8d6e4f0d0b586cab08c956d70e019f5e47297ef3bb157",
	"@owasp_crs_lts/REQUEST-944-APPLICATION-ATTACK-JAVA.conf":             "9d514918e3051ad903cb26d472f8fb0eaa87eb3d374479728455e69e46efd750",
	"@owasp_crs_lts/REQUEST-921-PROTOCOL-ATTACK.conf":                     "74c18e8cc4ac7415e026ee2967831e4745b51ebcadb2a23d12dd39e77afb600a",
	"@owasp_crs_lts/REQUEST-930-APPLICATION-ATTACK-LFI.conf":              "19fdab363f4305d2909ae5df544ac0ccaf4887fbd0374da14674c40bd8a48ba8",
	"@owasp_crs_lts/REQUEST-931-APPLICATION-ATTACK-RFI.conf":              "42b4c3d6da224404310529df782c38a0d7dc2b700d521f36bc4d412d60f08b86",
	"@owasp_crs_lts/REQUEST-934-APPLICATION-ATTACK-GENERIC.conf":          "159efb5b724aa27642601cf1d24d08aed992443a7c0542159d6bb3d0646310df",
	"@owasp_crs_lts/REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf": "b05aabe223c9613e40784d48137d6b8f2f2604b2efa1e50a165cc93b9294d658",
}

var crsIncludeDirectives = scopedCRSIncludes(ruleFiles, crsPrefilterChecksums)

func scopedCRSIncludes(root fs.FS, checksums map[string]string) string {
	const defaultInclude = "Include " + crsRuleGlob + "\n"
	files, err := fs.Glob(root, crsRuleGlob)
	// Coraza permits 100 Include directives. Two load its base config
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
