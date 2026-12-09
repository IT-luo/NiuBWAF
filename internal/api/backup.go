package api

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"

	"niubwaf/internal/service"
	"niubwaf/internal/store"
)

func (a *API) backupDir() string {
	return filepath.Join(a.DataDir, "backups")
}

// RunBackup 生成带时间戳的一致性热备份，并清理超出保留份数的旧备份
func (a *API) RunBackup() (string, error) {
	return a.Maintenance().Backup()
}

func (a *API) Maintenance() service.Maintenance {
	s := service.Maintenance{Store: a.Store, BackupDir: a.backupDir()}
	if a.Inspector != nil {
		s.RecordBackupResult = a.Inspector.RecordBackupResult
	}
	if a.ConsoleSessionScope != "" {
		s.PurgeSessions = a.Store.PurgeConsoleSessions
	} else {
		s.PurgeSessions = func() error {
			a.mu.Lock()
			defer a.mu.Unlock()
			a.purgeExpiredSessionsLocked()
			return nil
		}
	}
	return s
}

func (a *API) backup(w http.ResponseWriter, r *http.Request) {
	name, err := a.RunBackup()
	if err != nil {
		writeErr(w, 500, "备份失败: "+err.Error())
		return
	}
	a.audit(r, "数据库备份", name)
	writeJSON(w, map[string]string{"ok": "true", "name": name})
}

func (a *API) listBackups(w http.ResponseWriter, r *http.Request) {
	dir := a.backupDir()
	names, err := store.BackupNames(dir)
	if err != nil {
		log.Printf("读取数据库备份目录失败: %v", err)
		writeErr(w, http.StatusInternalServerError, "读取备份列表失败")
		return
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	out := []map[string]any{}
	for _, n := range names {
		info, err := os.Stat(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		out = append(out, map[string]any{"name": n, "size": info.Size(), "mtime": info.ModTime().Format("2006-01-02 15:04:05")})
	}
	writeJSON(w, out)
}
