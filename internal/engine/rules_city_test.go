package engine

import "testing"

func TestCityNamesFromOfflineDatabase(t *testing.T) {
	for _, name := range []string{"Shenzhen City", "深圳市", "深圳"} {
		if normalizeRuleCity(name) != "深圳" {
			t.Errorf("city name differs for %q", name)
		}
	}
}

func TestCityRestrictedPath(t *testing.T) {
	rule := mustCompile(t, "and", `[{"field":"path","op":"prefix","value":"/admin"},{"field":"city","op":"ne","value":"厦门"}]`, "block")
	for _, tc := range []struct {
		path, city string
		block      bool
	}{
		{"/admin", "厦门市", false},
		{"/admin", "Xiamen", false},
		{"/admin", "福州市", true},
		{"/admin", "", true},
		{"/public", "", false},
	} {
		in := &RuleInput{Path: tc.path}
		in.LookupCity = func() string { return tc.city }
		if got := rule.Match(in); got != tc.block {
			t.Errorf("path %q, city %q: block = %v, want %v", tc.path, tc.city, got, tc.block)
		}
	}
	if got := rule.MatchReplay(&RuleInput{Path: "/admin"}); got != MatchUnknown {
		t.Errorf("replay without city: got %v, want unknown", got)
	}
}
