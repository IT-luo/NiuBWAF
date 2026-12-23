package engine

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"math/bits"
	"regexp"
	"regexp/syntax"
	"strings"
	"sync"

	"github.com/corazawaf/coraza/v3/experimental/plugins"
	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
	"github.com/corazawaf/coraza/v3/niubadapter"
)

var (
	originalCompressWhitespace = niubadapter.Transformation("compressWhitespace")
	originalReplaceComments    = niubadapter.Transformation("replaceComments")
)

func init() {
	plugins.RegisterOperator("niubwafrx", guardedRegex)
	plugins.RegisterTransformation("compressWhitespace", compressWhitespace)
	plugins.RegisterTransformation("replaceComments", replaceComments)
}

func compressWhitespace(value string) (string, bool, error) {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b >= 0x80 || (b >= '\t' && b <= '\r') || (b == ' ' && i > 0 && value[i-1] == ' ') {
			return originalCompressWhitespace(value)
		}
	}
	return value, false, nil
}

func replaceComments(value string) (string, bool, error) {
	if !strings.Contains(value, "/*") {
		return value, false, nil
	}
	return originalReplaceComments(value)
}

var explicitRegex = regexp.MustCompile(`(?m)^([\t ]*SecRule[\t ]+[^\t \r\n]+[\t ]+"!?)@rx `)

var guardedFiles = sync.OnceValue(func() map[string][]byte {
	out := make(map[string][]byte)
	for name, checksum := range crsPrefilterChecksums {
		original, err := fs.ReadFile(ruleFiles, name)
		if err == nil && fmt.Sprintf("%x", sha256.Sum256(original)) == checksum {
			out[name] = explicitRegex.ReplaceAll(original, []byte(`${1}@niubwafrx `))
		}
	}
	return out
})

type optimizedRuleFS struct{ embeddedRuleFS }

func (root optimizedRuleFS) Open(name string) (fs.File, error) {
	file, err := root.embeddedRuleFS.Open(name)
	if err != nil {
		return nil, err
	}
	if data, ok := guardedFiles()[strings.ReplaceAll(name, `\`, `/`)]; ok {
		return &guardedRuleFile{File: file, data: bytes.NewReader(data)}, nil
	}
	return file, nil
}

type guardedRuleFile struct {
	fs.File
	data *bytes.Reader
}

func (f *guardedRuleFile) Read(p []byte) (int, error) { return f.data.Read(p) }

type punctuationRegex struct {
	base plugintypes.Operator
	set  string
}

func guardedRegex(opts plugintypes.OperatorOptions) (plugintypes.Operator, error) {
	base, err := niubadapter.Regex(opts)
	if err != nil || !opts.RxPreFilterEnabled || strings.Contains(opts.Arguments, "%{") {
		return base, err
	}
	getSet := func() (any, error) {
		pattern, err := syntax.Parse(opts.Arguments, syntax.Perl)
		if err != nil {
			return "", nil
		}
		return requiredPunctuation(pattern).String(), nil
	}
	var checked any
	if opts.Memoizer == nil {
		checked, err = getSet()
	} else {
		key := fmt.Sprintf("niubwaf:punctuation:%x", sha256.Sum256([]byte(opts.Arguments)))
		checked, err = opts.Memoizer.Do(key, getSet)
	}
	set, _ := checked.(string)
	if err != nil {
		return base, nil
	}
	if set == "" {
		return base, nil
	}
	return &punctuationRegex{base: base, set: set}, nil
}

func (op *punctuationRegex) Evaluate(tx plugintypes.TransactionState, value string) bool {
	if len(value) >= 64 && !strings.ContainsAny(value, op.set) {
		ascii := true
		for i := 0; i < len(value); i++ {
			if value[i] >= 0x80 {
				ascii = false
				break
			}
		}
		if ascii {
			return false
		}
	}
	return op.base.Evaluate(tx, value)
}

func (op *punctuationRegex) CharMatchOnly() {
	if base, ok := op.base.(interface{ CharMatchOnly() }); ok {
		base.CharMatchOnly()
	}
}

// Printable ASCII punctuation is unaffected by Coraza's case folding and
// whitespace normalization. Each nonempty set is a necessary condition: any
// match has at least one of those bytes. Unknown or optional constructs never
// supply a condition, and every branch of an alternation must supply one.
type punctuation [2]uint64

func (p *punctuation) add(r rune) { p[r/64] |= 1 << (r % 64) }

func (p punctuation) count() int { return bits.OnesCount64(p[0]) + bits.OnesCount64(p[1]) }

func (p punctuation) String() string {
	var b strings.Builder
	for r := rune('!'); r <= '~'; r++ {
		if p[r/64]&(1<<(r%64)) != 0 {
			b.WriteByte(byte(r))
		}
	}
	return b.String()
}

func isPunctuation(r rune) bool {
	return '!' <= r && r <= '~' && (r < '0' || r > '9') && (r < 'A' || r > 'Z') && (r < 'a' || r > 'z')
}

func requiredPunctuation(re *syntax.Regexp) punctuation {
	var out punctuation
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if isPunctuation(r) {
				out.add(r)
				break
			}
		}
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if !isPunctuation(r) {
					return punctuation{}
				}
				out.add(r)
			}
		}
	case syntax.OpCapture, syntax.OpPlus:
		return requiredPunctuation(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min > 0 {
			return requiredPunctuation(re.Sub[0])
		}
	case syntax.OpConcat:
		for _, sub := range re.Sub {
			candidate := requiredPunctuation(sub)
			if n := candidate.count(); n > 0 && (out.count() == 0 || n < out.count()) {
				out = candidate
			}
		}
	case syntax.OpAlternate:
		for _, sub := range re.Sub {
			candidate := requiredPunctuation(sub)
			if candidate == (punctuation{}) {
				return punctuation{}
			}
			out[0] |= candidate[0]
			out[1] |= candidate[1]
		}
	}
	return out
}
