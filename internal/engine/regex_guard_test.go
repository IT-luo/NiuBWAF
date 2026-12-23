package engine

import (
	"regexp/syntax"
	"strings"
	"testing"
)

func TestRegexGuardRequiresPunctuationOnEveryBranch(t *testing.T) {
	for _, tc := range []struct{ pattern, want string }{
		{`word\(`, "("},
		{`word\(|reference:`, "(:"},
		{`word\(|reference`, ""},
		{`[+:]+|reference:`, "+:"},
		{`[[:space:]:]+`, ""},
		{`(?:\()+`, "("},
		{`(?:\(){0,2}word`, ""},
		{`(?:\(){2}word`, "("},
	} {
		pattern, err := syntax.Parse(tc.pattern, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		if got := requiredPunctuation(pattern).String(); got != tc.want {
			t.Errorf("%s: required punctuation %q, want %q", tc.pattern, got, tc.want)
		}
	}
}

func TestCompressWhitespaceMatchesCoraza(t *testing.T) {
	for _, value := range []string{"", " ", strings.Repeat("Catalog shipping details. ", 160), "a  b", "a\tb", "\r\n", "a\u00a0b", "a\u0085b", "a\xa0b", "a\x85b", "陶器 à Å ą 你"} {
		want, wantChanged, wantErr := originalCompressWhitespace(value)
		got, changed, err := compressWhitespace(value)
		if got != want || changed != wantChanged || err != wantErr {
			t.Errorf("%q: got %q, %v, %v, want %q, %v, %v", value, got, changed, err, want, wantChanged, wantErr)
		}
	}
}

func TestReplaceCommentsMatchesCoraza(t *testing.T) {
	for _, value := range []string{"", "a/b", "a*b", "a/*b*/c", "a/*b", "a/**/b/c", "a/*b*/陶器"} {
		want, wantChanged, wantErr := originalReplaceComments(value)
		got, changed, err := replaceComments(value)
		if got != want || changed != wantChanged || err != wantErr {
			t.Errorf("%q: got %q, %v, %v, want %q, %v, %v", value, got, changed, err, want, wantChanged, wantErr)
		}
	}
}
