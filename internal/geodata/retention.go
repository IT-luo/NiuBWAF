package geodata

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"niubwaf/internal/statefile"
)

const retainedGeoVersions = 2
const rollbackFile = "rollback"

func lockUpdate(root string) (*os.File, error) {
	if err := os.MkdirAll(root, 0700); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(filepath.Join(root, ".update.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	locked, err := statefile.TryExclusiveLock(file)
	if !locked {
		file.Close()
		if err == nil {
			err = ErrBusy
		}
		return nil, err
	}
	return file, nil
}

func dbipVersionName(name string) string {
	version := strings.TrimPrefix(name, ".previous-")
	if monthPattern.MatchString(version) {
		return version
	}
	return ""
}

func pruneDBIP(root, keepVersion string, staging bool) error {
	active, _, err := readSelection(root)
	if err != nil {
		return err
	}
	return pruneVersions(root, active, keepVersion, true, staging)
}

func pruneXDB(root, keepVersion string, staging bool) error {
	active, err := readXDBSelection(root)
	if err != nil {
		return err
	}
	return pruneVersions(root, active, keepVersion, false, staging)
}

// Only versioned files and pending files owned by this updater are eligible
// for removal. The caller holds the shared update lock.
func pruneVersions(root, active, keepVersion string, dbip, staging bool) error {
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	type candidate struct {
		name    string
		version string
		info    os.FileInfo
	}
	var versions []candidate
	for _, entry := range entries {
		name := entry.Name()
		version := strings.TrimSuffix(name, ".xdb")
		path := filepath.Join(root, name)
		if dbip {
			if !entry.IsDir() {
				continue
			}
			if strings.HasPrefix(name, ".pending-dbip-") {
				if err := removeDBIPFiles(path); err != nil {
					return err
				}
				continue
			}
			version = dbipVersionName(name)
			if version == "" {
				continue
			}
		} else {
			if !entry.Type().IsRegular() {
				continue
			}
			if strings.HasPrefix(name, ".pending-xdb-") {
				if err := removeIfPresent(path); err != nil {
					return err
				}
				continue
			}
			if version == name || !isXDBVersion(version) {
				continue
			}
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		versions = append(versions, candidate{name: name, version: version, info: info})
	}
	sort.SliceStable(versions, func(i, j int) bool {
		if dbip {
			return versions[i].version > versions[j].version
		}
		return versions[i].info.ModTime().After(versions[j].info.ModTime())
	})
	kept := make(map[string]bool, retainedGeoVersions)
	rollback := keepVersion
	if staging {
		rollback = ""
		data, err := os.ReadFile(filepath.Join(root, rollbackFile))
		if err == nil {
			rollback = strings.TrimSpace(string(data))
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	for _, item := range versions {
		if item.version == active || item.version == rollback {
			kept[item.version] = true
		}
	}
	for _, item := range versions {
		if (!staging || item.version != keepVersion) && len(kept) < retainedGeoVersions {
			kept[item.version] = true
		}
	}
	for _, item := range versions {
		if kept[item.version] || item.version == keepVersion {
			continue
		}
		path := filepath.Join(root, item.name)
		if dbip {
			err = removeDBIPFiles(path)
		} else {
			err = removeIfPresent(path)
		}
		if err != nil {
			return err
		}
	}
	return statefile.SyncDirectory(root)
}

func rememberRollback(root, version string) error {
	if version == "" {
		return nil
	}
	file, err := os.CreateTemp(root, ".rollback-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.WriteString(version + "\n")
	if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	return publishSelection(file.Name(), filepath.Join(root, rollbackFile), statefile.SyncDirectory)
}

func removeDBIPFiles(dir string) error {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	allowed := map[string]bool{digestFile: true}
	for _, db := range databases {
		allowed[db.name()] = true
	}
	for _, entry := range entries {
		if entry.IsDir() || (!allowed[entry.Name()] && !strings.HasPrefix(entry.Name(), ".digests-")) {
			return errors.New("地域库版本目录含有未受管理的文件")
		}
	}
	for _, entry := range entries {
		if err := removeIfPresent(filepath.Join(dir, entry.Name())); err != nil {
			return err
		}
	}
	return removeIfPresent(dir)
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func logRetentionError(err error) {
	if err != nil {
		log.Printf("清理旧地域库失败: %v", err)
	}
}
