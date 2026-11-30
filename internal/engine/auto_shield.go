package engine

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const AutoShieldWindowSeconds = 10

type AutoShieldPolicy struct {
	scope        string
	Rate         int `json:"rate"`
	Burst        int `json:"burst"`
	Trigger      int `json:"trigger"`
	Recover      int `json:"recover"`
	HoldSeconds  int `json:"hold_seconds"`
	QuietSeconds int `json:"quiet_seconds"`
}

var shieldMethod = regexp.MustCompile("^[A-Z][A-Z0-9_-]*$")

func compileAutoShield(def RuleDef, rule *CompiledRule) (*AutoShieldPolicy, error) {
	if (def.SiteID <= 0 && def.SiteDomain == "") || rule.Logic != "and" || len(rule.Conditions) != 2 {
		return nil, fmt.Errorf("自动加盾须指定单个站点，且匹配条件为精确路径和请求方法（AND）")
	}
	path, method := "", ""
	for i := range rule.Conditions {
		cond := &rule.Conditions[i]
		if cond.op != "eq" {
			break
		}
		switch cond.field {
		case "path":
			path = cond.value
			if u, err := url.ParseRequestURI(path); err == nil && !u.IsAbs() && len(u.EscapedPath()) < maxCondValueScan {
				cond.value = u.EscapedPath()
			} else {
				path = ""
			}
		case "method":
			method = cond.value
		}
	}
	if !strings.HasPrefix(path, "/") || len(path) >= maxCondValueScan || strings.ContainsAny(path, "?#\r\n") || !shieldMethod.MatchString(method) {
		return nil, fmt.Errorf("自动加盾须设置等于指定 URL 路径和 HTTP 方法的两个条件，路径不含查询参数")
	}

	var config struct {
		Mode string `json:"mode"`
		AutoShieldPolicy
	}
	decoder := json.NewDecoder(strings.NewReader(def.ActionParam))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil || decoder.Decode(new(any)) != io.EOF || config.Mode != "auto" {
		return nil, fmt.Errorf("自动加盾参数格式无效")
	}
	policy := config.AutoShieldPolicy
	if policy.Rate < 1 || policy.Rate > 1_000_000 || policy.Burst < 0 || policy.Burst > 1_000_000 {
		return nil, fmt.Errorf("自动加盾每秒速率须为 1–1000000，突发容量须为 0–1000000")
	}
	if policy.Trigger < 1 || policy.Trigger > 10_000_000 || policy.Recover < 0 || policy.Recover >= policy.Trigger {
		return nil, fmt.Errorf("自动加盾每窗口触发阈值须为 1–10000000，恢复阈值须为非负数且低于触发阈值")
	}
	if policy.HoldSeconds < AutoShieldWindowSeconds || policy.HoldSeconds > 3600 ||
		policy.QuietSeconds < AutoShieldWindowSeconds || policy.QuietSeconds > 3600 || policy.QuietSeconds%AutoShieldWindowSeconds != 0 {
		return nil, fmt.Errorf("自动加盾最短持续时间和恢复观察时间须为 10–3600 秒，恢复观察时间须为 10 的倍数")
	}
	// Retain the endpoint in the policy identity so a rule edit resets tracking for its old scope.
	policy.scope = method + " " + path
	return &policy, nil
}
