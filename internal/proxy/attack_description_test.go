package proxy

import "testing"

func TestAttackDescription(t *testing.T) {
	for _, tt := range []struct {
		action string
		id     int
		msg    string
		want   string
	}{
		{"waf", 942440, "SQL Comment Sequence Detected", "检测到 SQL 注入特征（SQL 注释符）"},
		{"waf", 942440, "SQL Comment Sequence Detected（语义复核未确认，放行）", "检测到 SQL 注入特征（SQL 注释符）（语义复核未确认，放行）"},
		{"waf", 0, "SQL Comment Sequence Detected", "检测到 SQL 注入特征（SQL 注释符）"},
		{"waf", 941100, "Opaque upstream text", "检测到跨站脚本（XSS）特征"},
		{"waf", 930100, "Opaque upstream text", "检测到路径遍历特征"},
		{"semantic", 100203, "Opaque upstream text", "检测到命令注入特征"},
		{"waf", 0, "Unknown upstream rule", "命中 WAF 防护规则"},
		{"waf", 100010, "Request query argument limit exceeded", "查询参数数量超过检测上限"},
		{"waf", 100011, "Request body argument limit exceeded", "请求体参数数量超过检测上限"},
		{"cc", 0, "访问频率超出限制（CC 防护）", "访问频率超出限制（CC 防护）"},
		{"custom", 942440, "用户配置的原因", "用户配置的原因"},
		{"resp", 953100, "Response rule", "命中响应内容检测规则"},
	} {
		if got := AttackDescription(tt.action, tt.id, tt.msg); got != tt.want {
			t.Errorf("AttackDescription(%q, %d, %q) = %q, want %q", tt.action, tt.id, tt.msg, got, tt.want)
		}
	}
}

func TestAttackRuleTitlePreservesUnknownTitles(t *testing.T) {
	if got := AttackRuleTitle("Example custom English title"); got != "Example custom English title" {
		t.Fatalf("unclassified aggregate title was changed to %q", got)
	}
}
