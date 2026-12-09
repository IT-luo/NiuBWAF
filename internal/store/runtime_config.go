package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// RuntimePublisher validates the candidate and calls commit immediately before publication.
type RuntimePublisher func(*RuntimeConfig, func() (RuntimeVersion, error)) error

var ErrRuntimeCandidate = errors.New("代理配置未提交")

type configWriter interface {
	Exec(string, ...any) (sql.Result, error)
	QueryRow(string, ...any) *sql.Row
}

// RuntimeEdit groups configuration writes on the candidate transaction.
type RuntimeEdit struct{ db configWriter }

func (s *Store) EditRuntime(edit func(*RuntimeEdit) error, publish RuntimePublisher) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := lockRuntimeWriter(tx); err != nil {
		return err
	}
	if err := edit(&RuntimeEdit{tx}); err != nil {
		return err
	}
	return s.publishRuntimeEdit(tx, publish, tx.Commit)
}

func lockRuntimeWriter(tx *sql.Tx) error {
	_, err := tx.Exec(`UPDATE runtime_versions SET id=id WHERE 0`)
	return err
}

func (s *Store) publishRuntimeEdit(tx *sql.Tx, publish RuntimePublisher, commit func() error) error {
	cfg, err := readRuntimeConfig(tx)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRuntimeCandidate, err)
	}
	err = publish(cfg, func() (RuntimeVersion, error) {
		v, err := recordRuntime(tx, cfg, s.runtimeProgramVersion)
		if err != nil {
			return v, err
		}
		return v, commit()
	})
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRuntimeCandidate, err)
	}
	return nil
}

// RuntimeConfig contains only inputs used by the proxy. Never serialize it
// to the console: site credentials and private keys are included.
type RuntimeConfig struct {
	Sites        []Site
	Policies     map[int64]APIPolicy
	Uploads      map[int64][]UploadPolicy
	Exclusions   []Exclusion
	Rules        []CustomRule
	IPs          []IPEntry
	Certificates []ManagedSiteCertificate
	Bans         map[string]int64
	Settings     map[string]string
}

var runtimeKeys = []string{"bot_verify_crawlers", "bot_path_limit", "allowed_content_types", "trusted_proxies", "body_scan_kb", "body_inspect_kb", "block_page", "reputation_enabled", "rep_window", "rep_threshold", "rep_ban_ttl", "rep_max_ttl", "geoip_mode", "geoip_countries", "semantic_mode"}

func ChangesRuntimeSettings(updates map[string]string) bool {
	for _, key := range runtimeKeys {
		if _, ok := updates[key]; ok {
			return true
		}
	}
	return false
}

// ReadRuntimeConfig releases the SQLite snapshot before any compilation.
func (s *Store) ReadRuntimeConfig() (*RuntimeConfig, error) {
	tx, err := s.DB.BeginTx(context.Background(), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	c, err := readRuntimeConfig(tx)
	if err != nil {
		return nil, err
	}
	return c, tx.Commit()
}

func readRuntimeConfig(tx *sql.Tx) (*RuntimeConfig, error) {
	var err error
	now := time.Now().Format(time.DateTime)
	c := &RuntimeConfig{}
	if c.Sites, err = queryListSites(tx); err != nil {
		return nil, fmt.Errorf("读取站点失败: %w", err)
	}
	if c.Policies, err = queryEnabledAPIPolicies(tx); err != nil {
		return nil, fmt.Errorf("读取接口策略失败: %w", err)
	}
	if c.Uploads, err = queryUploadPoliciesBySite(tx); err != nil {
		return nil, fmt.Errorf("读取上传策略失败: %w", err)
	}
	if c.Exclusions, err = queryListExclusions(tx); err != nil {
		return nil, fmt.Errorf("读取豁免失败: %w", err)
	}
	if c.Rules, err = queryListRules(tx); err != nil {
		return nil, fmt.Errorf("读取规则失败: %w", err)
	}
	if c.IPs, err = queryListIPs(tx, ""); err != nil {
		return nil, fmt.Errorf("读取IP 名单失败: %w", err)
	}
	if c.Certificates, err = queryManagedSiteCertificates(tx); err != nil {
		return nil, fmt.Errorf("读取证书失败: %w", err)
	}
	if c.Bans, err = queryActiveBans(tx, now); err != nil {
		return nil, fmt.Errorf("读取封禁失败: %w", err)
	}

	active := c.IPs[:0]
	for _, e := range c.IPs {
		if e.ExpiresAt == "" || e.ExpiresAt >= now {
			active = append(active, e)
		}
	}
	c.IPs = active
	args := make([]any, len(runtimeKeys))
	for i, key := range runtimeKeys {
		args[i] = key
	}
	placeholders := strings.TrimSuffix(strings.Repeat("?,", len(args)), ",")
	rows, err := tx.Query("SELECT key,value FROM settings WHERE key IN ("+placeholders+")", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	c.Settings = map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		c.Settings[k] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return c, nil
}
