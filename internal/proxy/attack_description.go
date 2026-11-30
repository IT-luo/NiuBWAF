package proxy

import (
	"strings"
	"unicode"
)

const semanticReviewAllowed = "（语义复核未确认，放行）"

// AttackDescription returns the display summary for a recorded attack.
func AttackDescription(action string, ruleID int, message string) string {
	message = strings.TrimSpace(message)
	ruleMessage, allowed := strings.CutSuffix(message, semanticReviewAllowed)
	if description := attackRuleDescription(action, ruleID, ruleMessage); description != "" {
		if allowed {
			return description + semanticReviewAllowed
		}
		return description
	}
	if strings.ContainsFunc(message, func(r rune) bool { return unicode.Is(unicode.Han, r) }) {
		return message
	}
	if action == "waf" {
		return "命中 WAF 防护规则"
	}
	if action == "resp" {
		return "命中响应内容检测规则"
	}
	return DiagnosticRuleReason(action, 0)
}

// AttackRuleTitle localizes known titles when an aggregate supplies only the
// original message, without guessing the action or hiding distinct titles.
func AttackRuleTitle(message string) string {
	if description := attackRuleDescription("waf", 0, strings.TrimSpace(message)); description != "" {
		return description
	}
	return message
}

// attackRuleDescription returns fixed strings only. The original rule message
// can contain matched request data and is never copied into diagnostics.
func attackRuleDescription(action string, ruleID int, message string) string {
	if action != "waf" && action != "semantic" {
		return ""
	}
	switch {
	case ruleID == 100010 || strings.EqualFold(message, "Request query argument limit exceeded"):
		return "查询参数数量超过检测上限"
	case ruleID == 100011 || strings.EqualFold(message, "Request body argument limit exceeded"):
		return "请求体参数数量超过检测上限"
	}
	if strings.EqualFold(message, "SQL Comment Sequence Detected") {
		return "检测到 SQL 注入特征（SQL 注释符）"
	}
	category := categoryOf(action, ruleID, "")
	if category == "其他" {
		message = strings.ToLower(message)
		switch {
		case strings.Contains(message, "sql injection"):
			category = "SQL 注入"
		case strings.Contains(message, "xss attack"), strings.Contains(message, "cross-site scripting"):
			category = "XSS"
		case strings.Contains(message, "path traversal"), strings.Contains(message, "directory traversal"):
			category = "目录穿越"
		case strings.Contains(message, "command injection"):
			category = "命令注入"
		}
	}
	switch category {
	case "SQL 注入":
		return "检测到 SQL 注入特征"
	case "XSS":
		return "检测到跨站脚本（XSS）特征"
	case "目录穿越":
		return "检测到路径遍历特征"
	case "命令注入":
		return "检测到命令注入特征"
	case "代码注入":
		return "检测到代码注入特征"
	case "信息泄露":
		return "检测到信息泄露特征"
	case "协议异常":
		return "检测到 HTTP 协议异常"
	}
	return ""
}
