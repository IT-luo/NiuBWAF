package store

import (
	"slices"
	"strings"
)

func NormalizeDomainAliases(primary, raw string) (string, error) {
	aliases := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '，' || r == '\n'
	})
	if len(aliases) > 32 {
		return "", configInvalid("单个站点最多绑定 32 个额外域名")
	}
	seen := map[string]bool{strings.ToLower(primary): true}
	result := make([]string, 0, len(aliases))
	for _, alias := range aliases {
		if strings.TrimSpace(alias) == "" {
			continue
		}
		domain, err := canonicalConfigDomain(alias)
		if err != nil {
			return "", err
		}
		if seen[domain] {
			return "", configInvalid("站点域名重复: %s", domain)
		}
		seen[domain] = true
		result = append(result, domain)
	}
	slices.Sort(result)
	return strings.Join(result, ","), nil
}

func (s Site) Domains() []string {
	domains := []string{s.Domain}
	if s.DomainAliases != "" {
		domains = append(domains, strings.Split(s.DomainAliases, ",")...)
	}
	return domains
}
