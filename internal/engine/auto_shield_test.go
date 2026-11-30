package engine

import (
	"strings"
	"testing"
)

func TestCompileAutoShieldScope(t *testing.T) {
	valid := RuleDef{
		SiteID: 1, Logic: "and", Action: RuleActionRateLimit,
		Conditions:  `[{"field":"path","op":"eq","value":"/api/login"},{"field":"method","op":"eq","value":"POST"}]`,
		ActionParam: `{"mode":"auto","rate":10,"burst":0,"trigger":100,"recover":30,"hold_seconds":120,"quiet_seconds":60}`,
	}
	rule, err := CompileRule(valid)
	if err != nil || rule.AutoShield == nil || rule.AutoShield.Trigger != 100 {
		t.Fatalf("expected valid automatic shield, got %+v, %v", rule.AutoShield, err)
	}
	escaped := valid
	escaped.Conditions = strings.Replace(valid.Conditions, "/api/login", "/api%2Flogin", 1)
	rule, err = CompileRule(escaped)
	if err != nil {
		t.Fatal(err)
	}
	input := RuleInput{Method: "POST", Path: "/api/login", EscapedPath: "/api%2Flogin"}
	if !rule.Match(&input) || rule.MatchReplay(&input) != MatchTrue {
		t.Fatal("encoded endpoint must match in both live traffic and replay")
	}
	input.Method = "post"
	if rule.Match(&input) || rule.MatchReplay(&input) != MatchFalse {
		t.Fatal("different HTTP method spelling must not share a shield")
	}
	input.Method, input.EscapedPath = "POST", "/api/login"
	if rule.Match(&input) || rule.MatchReplay(&input) != MatchFalse {
		t.Fatal("distinct request paths must not share a shield")
	}
	for name, change := range map[string]func(*RuleDef){
		"global scope": func(d *RuleDef) { d.SiteID = 0 },
		"or logic":     func(d *RuleDef) { d.Logic = "or" },
		"prefix":       func(d *RuleDef) { d.Conditions = strings.Replace(d.Conditions, `"eq"`, `"prefix"`, 1) },
		"high recover": func(d *RuleDef) { d.ActionParam = strings.Replace(d.ActionParam, "30", "100", 1) },
		"partial quiet window": func(d *RuleDef) {
			d.ActionParam = strings.Replace(d.ActionParam, "60", "61", 1)
		},
	} {
		t.Run(name, func(t *testing.T) {
			d := valid
			change(&d)
			if _, err := CompileRule(d); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}
