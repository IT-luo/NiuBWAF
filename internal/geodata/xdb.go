package geodata

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"niubwaf/internal/statefile"
)

const (
	xdbName     = "ip2region_v4.xdb"
	xdbDir      = "ip2region"
	maxXDB      = 100 << 20
	xdbMetadata = "https://api.github.com/repos/lionsoul2014/ip2region/contents/data"
	xdbOfficial = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/" + xdbName
)

type XDBStatus struct {
	LoadedDigest string `json:"loaded_digest,omitempty"`
	Active       string `json:"active,omitempty"`
	Latest       string `json:"latest,omitempty"`
	Error        string `json:"error,omitempty"`
}

// SetActive discards a previously verified legacy match if the loaded contents changed.
func (s *XDBStatus) SetActive(gitDigest, version string) {
	s.LoadedDigest = gitDigest
	if version != "" || gitDigest != s.Active {
		s.Active = version
	}
}

// Selection identifies the exact releases displayed by the shared update action.
type Selection struct {
	Version    string `json:"version,omitempty"`
	XDBVersion string `json:"xdb_version,omitempty"`
}

type Runtime struct {
	ActiveDBIP         func() string
	ActiveXDB          func() string
	ActiveXDBGitDigest func() string
	ApplyDBIP          func(string) error
	ApplyXDB           func(path string, selectVersion func() error) error
}

// Refresh checks or updates both sources. A non-nil selection installs just
// the requested releases. With a nil selection, auto installs newer releases.
func (u *Updater) Refresh(ctx context.Context, runtime Runtime, selection *Selection, auto bool) error {
	return u.refresh(ctx, runtime, selection, auto, false)
}

func (u *Updater) refresh(ctx context.Context, runtime Runtime, selection *Selection, auto, backgroundCheck bool) error {
	if !u.task.TryLock() {
		return ErrBusy
	}
	defer u.task.Unlock()
	var wanted Selection
	if selection != nil {
		wanted = *selection
		if (wanted.Version == "" && wanted.XDBVersion == "") ||
			(wanted.Version != "" && (!monthPattern.MatchString(wanted.Version) || wanted.Version <= runtime.ActiveDBIP())) ||
			(wanted.XDBVersion != "" && (!isXDBVersion(wanted.XDBVersion) || wanted.XDBVersion == runtime.ActiveXDB())) {
			return ErrReleaseChanged
		}
	}
	installDBIP, installXDB := auto || wanted.Version != "", auto || wanted.XDBVersion != ""
	if (installDBIP || installXDB) && u.canInstallUpdates() {
		lock, err := lockUpdate(u.root)
		if err != nil {
			return err
		}
		defer lock.Close()
	}
	var newerThan func() string
	if auto {
		newerThan = runtime.ActiveDBIP
	}
	dbDone := make(chan error, 1)
	if selection != nil && !installDBIP {
		dbDone <- nil
	} else {
		go func() {
			_, err := u.updateDBIP(ctx, installDBIP, wanted.Version, runtime.ApplyDBIP, newerThan)
			dbDone <- err
		}()
	}
	var xdbFound bool
	var xdbErr error
	if selection == nil || installXDB {
		xdbFound, xdbErr = u.updateXDB(ctx, runtime, installXDB, wanted.XDBVersion)
	}
	dbErr := <-dbDone
	if backgroundCheck {
		status := u.Status()
		if dbErr == nil && status.Error != "" {
			dbErr = errors.New(status.Error)
		}
		if xdbErr == nil && status.XDB != nil && status.XDB.Error != "" {
			xdbErr = errors.New(status.XDB.Error)
		}
		return errors.Join(dbErr, xdbErr)
	}
	if selection != nil {
		if !installDBIP {
			dbErr = nil
		}
		if !installXDB {
			xdbErr = nil
		}
	} else if !auto && (dbErr == nil || (xdbFound && xdbErr == nil)) && ctx.Err() == nil {
		return nil
	}
	return errors.Join(dbErr, xdbErr)
}

// InstallSelection reports each successful activation even if another source fails.
func (u *Updater) InstallSelection(ctx context.Context, runtime Runtime, selection Selection) (Selection, error) {
	var installed Selection
	applyDBIP, applyXDB := runtime.ApplyDBIP, runtime.ApplyXDB
	runtime.ApplyDBIP = func(version string) error {
		err := applyDBIP(version)
		if err == nil && runtime.ActiveDBIP() == version {
			installed.Version = version
		}
		return err
	}
	runtime.ApplyXDB = func(path string, selectVersion func() error) error {
		err := applyXDB(path, selectVersion)
		if err == nil {
			installed.XDBVersion = runtime.ActiveXDB()
		}
		return err
	}
	err := u.Refresh(ctx, runtime, &selection, false)
	return installed, err
}

func (u *Updater) RunRefresh(ctx context.Context, runtime Runtime, auto bool) <-chan struct{} {
	return runDaily(ctx, func() error { return u.refresh(ctx, runtime, nil, auto, true) })
}

type xdbRelease struct {
	url, digest string
	size        int64
	sequence    uint64
	expiresAt   time.Time
}

func (u *Updater) discoverXDB(ctx context.Context) (xdbRelease, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if u.xdbGoProxy {
		return u.discoverAcceleratedXDB(ctx)
	}
	if u.mirror != nil {
		page, err := u.readMirrorManifest(ctx, "ip2region.json")
		if err == downloadResponseError(http.StatusNotFound) {
			return xdbRelease{}, nil // Existing DB-IP-only mirror.
		}
		if err != nil {
			return xdbRelease{}, err
		}
		var manifest struct {
			SHA256    string    `json:"sha256"`
			Sequence  uint64    `json:"sequence"`
			ExpiresAt time.Time `json:"expires_at"`
		}
		if err := json.Unmarshal([]byte(page), &manifest); err != nil {
			return xdbRelease{}, errors.New("ip2region 镜像清单格式无效")
		}
		manifest.SHA256 = strings.ToLower(manifest.SHA256)
		if !hexSHA256.MatchString(manifest.SHA256) {
			return xdbRelease{}, errors.New("ip2region 镜像清单缺少有效 SHA-256 摘要")
		}
		if len(u.publicKey) != 0 && (manifest.Sequence == 0 || !manifest.ExpiresAt.After(time.Now())) {
			return xdbRelease{}, errors.New("ip2region 签名清单缺少发布序号或已过期")
		}
		return xdbRelease{url: u.mirror.JoinPath(xdbName).String(), digest: manifest.SHA256, sequence: manifest.Sequence, expiresAt: manifest.ExpiresAt}, nil
	}
	page, err := u.readPage(ctx, xdbMetadata)
	if err != nil {
		return xdbRelease{}, err
	}
	var files []struct {
		Name string `json:"name"`
		Type string `json:"type"`
		SHA  string `json:"sha"`
		Size int64  `json:"size"`
	}
	if err := json.Unmarshal([]byte(page), &files); err != nil {
		return xdbRelease{}, err
	}
	for _, file := range files {
		if file.Name == xdbName && file.Type == "file" && hexSHA1.MatchString(file.SHA) && file.Size >= 256+256*256*8+14 && file.Size <= maxXDB {
			return xdbRelease{url: xdbOfficial, digest: file.SHA, size: file.Size}, nil
		}
	}
	return xdbRelease{}, errors.New("上游缺少有效的 ip2region IPv4 文件信息")
}

func (u *Updater) updateXDB(ctx context.Context, runtime Runtime, install bool, expected string) (bool, error) {
	release, discoveryErr := u.discoverXDB(ctx)
	err := discoveryErr
	applied := false
	if err == nil && expected != "" && expected != release.digest {
		err = ErrReleaseChanged
	}
	root := filepath.Join(u.root, xdbDir)
	var previous string
	if runtime.ActiveXDB != nil {
		previous = runtime.ActiveXDB()
	}
	status := &XDBStatus{Latest: release.digest}
	// Blob IDs have no chronological ordering. Never auto-replace an existing
	// database with the pinned snapshot; the operator can select it explicitly.
	if u.xdbGoProxy && expected == "" && (previous != "" || (runtime.ActiveXDBGitDigest != nil && runtime.ActiveXDBGitDigest() != "")) {
		install = false
	}
	if err == nil && u.mirror == nil && release.digest != "" && previous == "" && runtime.ActiveXDBGitDigest != nil && runtime.ActiveXDBGitDigest() == release.digest {
		status.Active = release.digest
		if expected != "" {
			err = ErrReleaseChanged
		}
	}
	var newerSequence bool
	if err == nil && release.sequence != 0 && len(u.publicKey) != 0 {
		newerSequence, err = checkXDBSequence(root, release)
	}
	if err == nil && install && release.digest != "" && release.digest == previous && newerSequence {
		if err = ctx.Err(); err == nil {
			err = selectXDB(root, release)
		}
	} else if err == nil && install && release.digest != "" && release.digest != previous && status.Active == "" {
		var path string
		var staged bool
		if !u.canInstallUpdates() {
			err = ErrUntrustedUpdate
		} else {
			path, staged, err = u.stageXDB(ctx, release)
		}
		if err == nil {
			err = ctx.Err()
		}
		if err == nil {
			err = runtime.ApplyXDB(path, func() error {
				if err := ctx.Err(); err != nil {
					return err
				}
				return selectXDB(root, release)
			})
			applied = err == nil
		}
		if applied {
			logRetentionError(rememberRollback(root, previous))
			logRetentionError(pruneXDB(root, previous, false))
		} else if staged {
			logRetentionError(removeIfPresent(path))
		}
	}
	if ctx.Err() != nil && !applied {
		return false, ctx.Err()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if applied || status.Active != "" || (err == nil && release.digest != "" && release.digest == previous) {
		u.xdbInstallError = ""
	} else if install && discoveryErr == nil && err != nil && !errors.Is(err, ErrReleaseChanged) {
		u.xdbInstallError = err.Error()
	}
	status.Error = u.xdbInstallError
	if discoveryErr != nil {
		status.Error = discoveryErr.Error()
	} else if !install && err != nil {
		status.Error = err.Error()
	}
	u.status.XDB = status
	return release.digest != "", err
}

func (u *Updater) stageXDB(ctx context.Context, release xdbRelease) (string, bool, error) {
	root := filepath.Join(u.root, xdbDir)
	if err := pruneXDB(root, release.digest, true); err != nil {
		return "", false, err
	}
	path := filepath.Join(root, release.digest+".xdb")
	if verifyXDBFile(path, release.digest) == nil {
		return path, false, nil
	}
	if err := os.MkdirAll(root, 0700); err != nil {
		return "", false, err
	}
	if u.xdbGoProxy && release.url == xdbModuleURL+".zip" {
		primary, cancel := context.WithTimeout(ctx, 90*time.Second)
		file, staged, err := u.downloadGoProxyXDB(primary, root, path, release)
		cancel()
		if err == nil || ctx.Err() != nil || staged {
			return file, staged, err
		}
		file, staged, fallbackErr := u.downloadXDB(ctx, root, path, release, xdbPinnedRaw, "")
		if fallbackErr != nil {
			return file, staged, errors.Join(err, fallbackErr)
		}
		return file, staged, nil
	}
	if release.url != xdbOfficial {
		return u.downloadXDB(ctx, root, path, release, release.url, "")
	}

	primary, cancel := context.WithTimeout(ctx, 45*time.Second)
	file, staged, err := u.downloadXDB(primary, root, path, release, release.url, "")
	cancel()
	if err == nil || ctx.Err() != nil {
		return file, staged, err
	}
	// Both endpoints must return the exact blob identified during discovery.
	const blobs = "https://api.github.com/repos/lionsoul2014/ip2region/git/blobs/"
	file, staged, fallbackErr := u.downloadXDB(ctx, root, path, release, blobs+release.digest, "application/vnd.github.raw+json")
	if fallbackErr != nil {
		return "", false, errors.Join(fmt.Errorf("GitHub Raw: %w", err), fmt.Errorf("GitHub API: %w", fallbackErr))
	}
	return file, staged, nil
}

func (u *Updater) downloadXDB(ctx context.Context, root, path string, release xdbRelease, url, accept string) (string, bool, error) {
	body, err := u.getWithAccept(ctx, url, maxXDB, accept)
	if err != nil {
		return "", false, err
	}
	defer body.Close()
	return u.publishXDB(ctx, root, path, release, body)
}

func (u *Updater) publishXDB(ctx context.Context, root, path string, release xdbRelease, body io.Reader) (string, bool, error) {
	temp, err := os.CreateTemp(root, ".pending-xdb-*")
	if err != nil {
		return "", false, err
	}
	defer os.Remove(temp.Name())
	h := xdbHash(release.digest, release.size)
	n, copyErr := io.Copy(io.MultiWriter(temp, h), io.LimitReader(body, maxXDB+1))
	if err := errors.Join(copyErr, temp.Sync(), temp.Close()); err != nil {
		return "", false, err
	}
	if n == 0 || n > maxXDB || (release.size != 0 && release.size != n) ||
		hex.EncodeToString(h.Sum(nil)) != release.digest {
		return "", false, errors.New("ip2region 文件长度或摘要校验失败")
	}
	if err := ctx.Err(); err != nil {
		return "", false, err
	}
	if err := statefile.Replace(temp.Name(), path); err != nil {
		return "", false, err
	}
	return path, true, statefile.SyncDirectory(root)
}

func xdbHash(version string, size int64) hash.Hash {
	if hexSHA1.MatchString(version) {
		h := sha1.New()
		fmt.Fprintf(h, "blob %d\x00", size)
		return h
	}
	return sha256.New()
}

func isXDBVersion(version string) bool {
	return hexSHA1.MatchString(version) || hexSHA256.MatchString(version)
}

func verifyXDBFile(path, version string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() <= 0 || info.Size() > maxXDB {
		return errors.New("ip2region 文件长度无效")
	}
	h := xdbHash(version, info.Size())
	n, err := io.Copy(h, io.LimitReader(file, maxXDB+1))
	if err != nil {
		return err
	}
	if n != info.Size() || hex.EncodeToString(h.Sum(nil)) != version {
		return errors.New("ip2region 文件摘要校验失败")
	}
	return nil
}

func selectXDB(root string, release xdbRelease) error {
	if !release.expiresAt.IsZero() && !time.Now().Before(release.expiresAt) {
		return errors.New("ip2region 签名清单已过期")
	}
	if release.sequence == 0 {
		active, err := readXDBState(root)
		if err != nil {
			return err
		}
		if active.Sequence != 0 {
			floor, err := readStoredXDBFloor(root)
			if err != nil {
				return err
			}
			if active.Sequence > floor.Sequence {
				if err := writeXDBState(root, xdbSequenceFile, active, time.Time{}); err != nil {
					return err
				}
			}
		}
	}
	return writeXDBState(root, "active", xdbAcceptance{Sequence: release.sequence, SHA256: release.digest}, release.expiresAt)
}

func writeXDBState(root, name string, state xdbAcceptance, expiresAt time.Time) error {
	temp, err := os.CreateTemp(root, ".xdb-state-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	if state.Sequence == 0 {
		_, err = fmt.Fprintln(temp, state.SHA256)
	} else {
		err = json.NewEncoder(temp).Encode(state)
	}
	if err := errors.Join(err, temp.Sync(), temp.Close()); err != nil {
		return err
	}
	if !expiresAt.IsZero() && !time.Now().Before(expiresAt) {
		return errors.New("ip2region 签名清单已过期")
	}
	return publishSelection(temp.Name(), filepath.Join(root, name), statefile.SyncDirectory)
}

const xdbSequenceFile = "accepted.json"

type xdbAcceptance struct {
	Sequence uint64 `json:"sequence"`
	SHA256   string `json:"sha256"`
}

func checkXDBSequence(root string, release xdbRelease) (bool, error) {
	accepted, err := readXDBState(root)
	if err != nil {
		return false, err
	}
	if accepted.Sequence == 0 {
		accepted, err = readStoredXDBFloor(root)
		if err != nil {
			return false, err
		}
	}
	if release.sequence < accepted.Sequence || (release.sequence == accepted.Sequence && release.digest != accepted.SHA256) {
		return false, errors.New("ip2region 清单发布序号早于已接受版本或与已接受摘要不符")
	}
	return release.sequence > accepted.Sequence, nil
}

func readStoredXDBFloor(root string) (xdbAcceptance, error) {
	file, err := os.Open(filepath.Join(root, xdbSequenceFile))
	if errors.Is(err, os.ErrNotExist) {
		return xdbAcceptance{}, nil
	}
	if err != nil {
		return xdbAcceptance{}, err
	}
	defer file.Close()
	var accepted xdbAcceptance
	if err := json.NewDecoder(io.LimitReader(file, 1024)).Decode(&accepted); err != nil || accepted.Sequence == 0 || !hexSHA256.MatchString(accepted.SHA256) {
		return xdbAcceptance{}, errors.New("ip2region 已接受的发布序号无效")
	}
	return accepted, nil
}

// LiveXDB resolves the persisted XDB selection for startup and hot-upgrade workers.
func LiveXDB(dataDir, current string) (string, error) {
	root := filepath.Join(dataDir, rootName, xdbDir)
	version, err := readXDBSelection(root)
	if err != nil || version == "" || version == current {
		return "", err
	}
	path := filepath.Join(root, version+".xdb")
	if err := verifyXDBFile(path, version); err != nil {
		return "", err
	}
	return path, nil
}

func readXDBSelection(root string) (string, error) {
	state, err := readXDBState(root)
	return state.SHA256, err
}

func readXDBState(root string) (xdbAcceptance, error) {
	file, err := os.Open(filepath.Join(root, "active"))
	if errors.Is(err, os.ErrNotExist) {
		return xdbAcceptance{}, nil
	}
	if err != nil {
		return xdbAcceptance{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, 1025))
	if err != nil {
		return xdbAcceptance{}, err
	}
	if version := strings.TrimSpace(string(data)); len(data) <= 128 && isXDBVersion(version) {
		return xdbAcceptance{SHA256: version}, nil
	}
	var state xdbAcceptance
	if len(data) > 1024 || json.Unmarshal(data, &state) != nil || state.Sequence == 0 || !hexSHA256.MatchString(state.SHA256) {
		return xdbAcceptance{}, errors.New("ip2region 已选版本无效")
	}
	return state, nil
}

func XDBVersion(dataDir, path string) string {
	if filepath.Dir(path) != filepath.Join(dataDir, rootName, xdbDir) || filepath.Ext(path) != ".xdb" {
		return ""
	}
	version := strings.TrimSuffix(filepath.Base(path), ".xdb")
	if !isXDBVersion(version) {
		return ""
	}
	return version
}
