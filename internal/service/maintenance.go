package service

import (
	"fmt"
	"log"
	"time"
)

type Maintenance struct {
	Store interface {
		GetSetting(string) string
		CleanupLogs(int) error
		CreateBackup(string) (string, error)
	}
	BackupDir          string
	RecordBackupResult func(string, error) error
	PurgeSessions      func() error
}

func (s Maintenance) Backup() (string, error) {
	name, err := s.Store.CreateBackup(s.BackupDir)
	if s.RecordBackupResult != nil {
		if recordErr := s.RecordBackupResult(name, err); recordErr != nil {
			log.Printf("记录数据库备份巡检结果失败: %v", recordErr)
		}
	}
	return name, err
}

func (s Maintenance) CleanupLogs() error {
	days := 30
	fmt.Sscanf(s.Store.GetSetting("log_retention_days"), "%d", &days)
	if days <= 0 {
		return nil
	}
	return s.Store.CleanupLogs(days)
}

// PurgeLocalSessions runs under the caller's session lock. remove also revokes
// the identity and closes event streams associated with the token.
func PurgeLocalSessions(now time.Time, sessions map[string]time.Time, csrf map[string]string, remove func(string)) {
	for token, expiry := range sessions {
		if !now.Before(expiry) {
			remove(token)
		}
	}
	for token := range csrf {
		if _, ok := sessions[token]; !ok {
			delete(csrf, token)
		}
	}
}
