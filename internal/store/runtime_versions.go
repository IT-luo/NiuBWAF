package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"
)

const runtimeHistorySchema = `CREATE TABLE IF NOT EXISTS runtime_versions (
 id INTEGER PRIMARY KEY AUTOINCREMENT, published INTEGER NOT NULL, digest BLOB NOT NULL,
 format INTEGER NOT NULL, snapshot BLOB NOT NULL)`

// SetRuntimeProgramVersion is called during startup before publishing config.
func (s *Store) SetRuntimeProgramVersion(version string) { s.runtimeProgramVersion = version }

type RuntimeVersion struct {
	ProgramVersion string    `json:"program_version,omitempty"`
	Version        uint64    `json:"version"`
	PublishedAt    time.Time `json:"published_at"`
}

func (s *Store) RuntimeVersions() ([]RuntimeVersion, error) {
	rows, err := s.DB.Query(`SELECT id,published,program_version FROM runtime_versions ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RuntimeVersion{}
	for rows.Next() {
		var v RuntimeVersion
		var ts int64
		if err := rows.Scan(&v.Version, &ts, &v.ProgramVersion); err != nil {
			return nil, err
		}
		v.PublishedAt = time.UnixMilli(ts)
		out = append(out, v)
	}
	return out, rows.Err()
}

// The first column is the immutable row key. Only these columns may be replayed.
var versionTables = []struct{ name, columns string }{
	{"sites", "id,name,domain,upstream,enabled,waf_mode,auth_user,auth_pass,cc_rate,cc_burst,captcha,resp_detect,dynamic_mode,bot_mode,bot_strict,cert_pem,key_pem,http_redirect,created_at,domain_aliases,preserve_host,cc_auto_ban"},
	{"site_api_policies", "site_id,mode,prefix,document"},
	{"site_upload_policies", "site_id,policies"},
	{"exclusions", "id,site_id,rule_id,url_prefix,param,note,created_at"},
	{"custom_rules", "id,site_id,name,enabled,priority,logic,conditions,action,action_param,shadow,note,created_at"},
	{"ip_lists", "id,kind,ip,note,expires_at,created_at"},
	{"managed_certificate_sites", "site_id,certificate_id,domain"},
}

type runtimeArchive struct {
	Tables   map[string]json.RawMessage
	Settings map[string]string
}

// The active selection is separate from immutable history. Older databases
// without a selection continue to use their newest historical version.
const runtimeSelectionSchema = `CREATE TABLE IF NOT EXISTS runtime_version_selection (
 slot INTEGER PRIMARY KEY CHECK(slot=1), version INTEGER NOT NULL, digest BLOB NOT NULL)`
const currentRuntimeID = `coalesce((SELECT version FROM runtime_version_selection WHERE slot=1),(SELECT max(id) FROM runtime_versions),0)`

func (s *Store) CurrentRuntimeVersion() (uint64, error) {
	var id uint64
	err := s.DB.QueryRow("SELECT " + currentRuntimeID).Scan(&id)
	return id, err
}

func runtimeDigest(cfg *RuntimeConfig) ([32]byte, error) {
	// Include credentials omitted from public site JSON, and exclude live bans.
	view := *cfg
	view.Bans = nil
	private := make([][3]string, len(view.Sites))
	for i, site := range view.Sites {
		private[i] = [3]string{site.AuthPass, site.CertPEM, site.KeyPEM}
	}
	data, err := json.Marshal([]any{&view, private})
	return sha256.Sum256(data), err
}

func selectRuntimeVersion(tx *sql.Tx, id uint64, digest [32]byte) error {
	_, err := tx.Exec(`INSERT INTO runtime_version_selection(slot,version,digest) VALUES(1,?,?)
 ON CONFLICT(slot) DO UPDATE SET version=excluded.version,digest=excluded.digest`, id, digest[:])
	return err
}

func recordRuntime(tx *sql.Tx, cfg *RuntimeConfig, programVersion string) (RuntimeVersion, error) {
	var v RuntimeVersion
	digest, err := runtimeDigest(cfg)
	if err != nil {
		return v, err
	}
	var ts int64
	err = tx.QueryRow(`SELECT id,published,program_version FROM runtime_versions WHERE id=`+currentRuntimeID+` AND coalesce((SELECT digest FROM runtime_version_selection WHERE slot=1),runtime_versions.digest)=?`, digest[:]).Scan(&v.Version, &ts, &v.ProgramVersion)
	if err == nil {
		v.PublishedAt = time.UnixMilli(ts)
		return v, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return v, err
	}
	a := runtimeArchive{Tables: map[string]json.RawMessage{}, Settings: cfg.Settings}
	for _, t := range versionTables {
		var raw string
		if err := tx.QueryRow(`SELECT json_group_array(json_array(` + t.columns + `)) FROM ` + t.name).Scan(&raw); err != nil {
			return v, err
		}
		a.Tables[t.name] = json.RawMessage(raw)
	}
	data, err := json.Marshal(a)
	if err != nil {
		return v, err
	}
	ts = time.Now().UnixMilli()
	res, err := tx.Exec(`INSERT INTO runtime_versions(published,digest,format,snapshot,program_version) VALUES(?,?,1,?,?)`, ts, digest[:], data, programVersion)
	if err != nil {
		return v, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return v, err
	}
	if err = selectRuntimeVersion(tx, uint64(id), digest); err != nil {
		return v, err
	}
	_, err = tx.Exec(`DELETE FROM runtime_versions WHERE id<=?`, id-50)
	return RuntimeVersion{Version: uint64(id), PublishedAt: time.UnixMilli(ts), ProgramVersion: programVersion}, err
}

// After compilation, recheck the source under the SQLite writer lock. This also
// serializes overlapping workers during a hot upgrade.
func (s *Store) RecordRuntime(cfg *RuntimeConfig) (RuntimeVersion, error) {
	var v RuntimeVersion
	tx, err := s.DB.Begin()
	if err != nil {
		return v, err
	}
	defer tx.Rollback()
	if err = lockRuntimeWriter(tx); err != nil {
		return v, err
	}
	live, err := readRuntimeConfig(tx)
	if err != nil {
		return v, err
	}
	live.Bans = nil
	if !reflect.DeepEqual(live, cfg) {
		return v, errors.New("代理配置已变更，请重试")
	}
	v, err = recordRuntime(tx, cfg, s.runtimeProgramVersion)
	if err != nil {
		return v, err
	}
	return v, tx.Commit()
}

func restoreArchive(tx *sql.Tx, a runtimeArchive) error {
	for _, t := range versionTables {
		raw := string(a.Tables[t.name])
		if len(raw) == 0 || raw[0] != '[' {
			return errors.New("版本数据不完整")
		}
		cols := strings.Split(t.columns, ",")
		key := cols[0]
		from := ` FROM json_each(?)`
		missing := key + ` NOT IN (SELECT json_extract(value,'$[0]')` + from + `)`
		if t.name == "sites" {
			var count int
			if err := tx.QueryRow(`SELECT count(*) FROM sites WHERE `+missing+` AND id IN (SELECT site_id FROM alert_subscriptions)`, raw).Scan(&count); err != nil {
				return err
			}
			if count > 0 {
				return errors.New("回滚会删除含告警订阅的站点")
			}
		}
		where := ""
		var args []any
		if t.name == "sites" {
			where = " WHERE " + missing
			args = []any{raw}
		}
		if _, err := tx.Exec(`DELETE FROM `+t.name+where, args...); err != nil {
			return err
		}
		var values, updates []string
		if t.name == "sites" {
			// Free unique names before restoring sites that swapped domains.
			_, err := tx.Exec(`UPDATE sites SET domain='rollback-'||lower(hex(randomblob(24))) WHERE id IN
			 (SELECT s.id FROM sites s JOIN json_each(?) j ON s.id=json_extract(j.value,'$[0]')
			 WHERE s.domain<>json_extract(j.value,'$[2]'))`, raw)
			if err != nil {
				return err
			}
		}
		for i, col := range cols {
			value := fmt.Sprintf("json_extract(value,'$[%d]')", i)
			switch col {
			case "domain_aliases", "cc_auto_ban":
				value = "coalesce(" + value + ", '')"
			case "preserve_host":
				value = "coalesce(" + value + ", 0)"
			}
			values = append(values, value)
			if i > 0 {
				updates = append(updates, col+"=excluded."+col)
			}
		}
		filter := ` WHERE true`
		if t.name == "managed_certificate_sites" {
			filter = ` WHERE json_extract(value,'$[1]') IN (SELECT id FROM managed_certificates WHERE status NOT IN ('revoked','revoking'))`
		}
		_, err := tx.Exec(`INSERT INTO `+t.name+`(`+t.columns+`) SELECT `+strings.Join(values, ",")+from+filter+` ON CONFLICT(`+key+`) DO UPDATE SET `+strings.Join(updates, ","), raw)
		if err != nil {
			return err
		}
	}
	for _, key := range runtimeKeys {
		var err error
		if value, ok := a.Settings[key]; ok {
			_, err = tx.Exec(`INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)`, key, value)
		} else {
			_, err = tx.Exec(`DELETE FROM settings WHERE key=?`, key)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// The compiler calls commit exactly once, immediately before swapping its live view.
func (s *Store) RestoreRuntime(id uint64, user string, publish RuntimePublisher) error {
	if s.fileWrites {
		return s.files.audit.locked(func() error {
			segments, err := s.files.audit.segmentNames()
			if err != nil {
				return err
			}
			var last int64
			if len(segments) > 0 {
				last, _, err = s.files.audit.lastEntry(segments[len(segments)-1])
				if err != nil {
					return err
				}
			}
			return s.restoreRuntime(id, user, max(time.Now().UnixMicro(), last+1), publish)
		})
	}
	return s.restoreRuntime(id, user, 0, publish)
}

func (s *Store) restoreRuntime(id uint64, user string, auditFloor int64, publish RuntimePublisher) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = lockRuntimeWriter(tx); err != nil {
		return err
	}
	var data []byte
	var format int
	var published int64
	var programVersion string
	if err = tx.QueryRow(`SELECT format,snapshot,published,program_version FROM runtime_versions WHERE id=?`, id).Scan(&format, &data, &published, &programVersion); err != nil {
		return err
	}
	if format != 1 {
		return errors.New("不支持此版本格式")
	}
	var a runtimeArchive
	if err = json.Unmarshal(data, &a); err != nil {
		return err
	}
	if err = restoreArchive(tx, a); err != nil {
		return err
	}
	cfg, err := readRuntimeConfig(tx)
	if err != nil {
		return err
	}
	return publish(cfg, func() (RuntimeVersion, error) {
		v := RuntimeVersion{Version: id, PublishedAt: time.UnixMilli(published), ProgramVersion: programVersion}
		digest, err := runtimeDigest(cfg)
		if err != nil {
			return v, err
		}
		if err = selectRuntimeVersion(tx, id, digest); err != nil {
			return v, err
		}
		_, err = tx.Exec(`INSERT INTO audit_logs(id,user,action,detail) VALUES(max(?,coalesce((SELECT seq+1 FROM sqlite_sequence WHERE name='audit_logs'),1)),?,?,?)`, auditFloor, user, "回滚代理配置", fmt.Sprintf("target=%d version=%d", id, v.Version))
		if err != nil {
			return v, err
		}
		s.setMu.Lock()
		defer s.setMu.Unlock()
		if err = tx.Commit(); err != nil {
			return v, err
		}
		for _, key := range runtimeKeys {
			delete(s.settings, key)
		}
		for k, val := range cfg.Settings {
			s.settings[k] = val
		}
		s.settingsRevision++
		return v, nil
	})
}
