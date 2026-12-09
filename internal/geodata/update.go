package geodata

import (
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"log"
	"net/http"
	"net/url"
	"niubwaf/internal/background"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"niubwaf/internal/statefile"

	"github.com/oschwald/maxminddb-golang"
)

const (
	rootName      = "geo-data"
	maxPage       = 2 << 20
	maxGzip       = 256 << 20
	maxMMDB       = 512 << 20
	maxDBIPBundle = 512 << 20
)

var (
	monthPattern = regexp.MustCompile(`^20[0-9]{2}-(0[1-9]|1[0-2])$`)
	hexSHA1      = regexp.MustCompile(`^[a-f0-9]{40}$`)
	hexSHA256    = regexp.MustCompile(`^[a-f0-9]{64}$`)
	pageDigest   = regexp.MustCompile(`(?i)<dt>\s*SHA1SUM\s*</dt>\s*<dd[^>]*>\s*([a-f0-9]{40})\s*</dd>`)
	pageDownload = regexp.MustCompile(`href=['"](https://download\.db-ip\.com/free/dbip-[a-z]+-lite-[0-9-]+\.(?:csv|mmdb)\.gz)['"]`)
)

type database struct {
	kind string
	typ  string
}

var databases = [...]database{{"country", "DBIP-Country-Lite"}, {"city", "DBIP-City-Lite"}, {"asn", "DBIP-ASN-Lite"}}

func (db database) name() string { return "dbip-" + db.kind + "-lite.mmdb" }

func (db database) archive(month string) string {
	return strings.TrimSuffix(db.name(), ".mmdb") + "-" + month + ".mmdb.gz"
}

type artifact struct {
	url    string
	digest string
}

type Status struct {
	LastCheck       time.Time  `json:"last_check"`
	Latest          string     `json:"latest,omitempty"`
	Staged          string     `json:"staged,omitempty"`
	Error           string     `json:"error,omitempty"`
	XDB             *XDBStatus `json:"xdb,omitempty"`
	SignedUpdates   bool       `json:"signed_updates"`
	OfficialUpdates bool       `json:"official_updates,omitempty"`
}

var (
	ErrBusy           = errors.New("已有地域库操作正在运行")
	ErrReleaseChanged = errors.New("可用版本已变化，请重新检查")
)

type Updater struct {
	xdbGoProxy      bool
	root            string
	mirror          *url.URL
	client          *http.Client
	publicKey       ed25519.PublicKey
	task            sync.Mutex
	mu              sync.RWMutex
	status          Status
	installError    string
	xdbInstallError string
}

func New(dataDir, mirror string) (*Updater, error) {
	u := &Updater{root: filepath.Join(dataDir, rootName)}
	switch os.Getenv("NIUBWAF_XDB_SOURCE") {
	case "":
		u.xdbGoProxy = mirror == ""
	case "github":
	case "goproxy.cn":
		if mirror != "" {
			return nil, errors.New("请在签名地域库镜像与 goproxy.cn 快照之间选择一个来源")
		}
		u.xdbGoProxy = true
	default:
		return nil, errors.New("NIUBWAF_XDB_SOURCE 仅支持空值、github 或 goproxy.cn")
	}
	if mirror != "" {
		base, err := url.Parse(mirror)
		if err != nil || base.Scheme != "https" || base.Hostname() == "" || base.User != nil || base.RawQuery != "" || base.ForceQuery || base.Fragment != "" {
			return nil, errors.New("地域库镜像必须为 HTTPS 目录地址")
		}
		base.Path = strings.TrimRight(base.Path, "/") + "/"
		base.RawPath = ""
		u.mirror = base
	}
	u.client = &http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Host != via[0].URL.Host {
			return errors.New("地域库下载重定向不符合源站限制")
		}
		return nil
	}}
	return u, nil
}

func (u *Updater) Status() Status {
	u.mu.RLock()
	defer u.mu.RUnlock()
	status := u.status
	status.SignedUpdates = len(u.publicKey) != 0
	status.OfficialUpdates = u.mirror == nil
	if status.XDB != nil {
		xdb := *status.XDB
		status.XDB = &xdb
	}
	return status
}

func (u *Updater) canInstallUpdates() bool {
	return u.mirror == nil || len(u.publicKey) != 0
}

// Run checks on startup and every 24 hours. A nil apply callback only discovers releases.
func (u *Updater) Run(ctx context.Context, apply func(string) error) <-chan struct{} {
	return runDaily(ctx, func() error { _, err := u.update(ctx, apply != nil, "", apply); return err })
}

func runDaily(ctx context.Context, run func() error) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := background.Open(ctx, "geo.update")
		defer t.Close()
		for ctx.Err() == nil {
			delay := 24 * time.Hour
			t.Begin()
			err := run()
			t.End(ctx, err)
			if errors.Is(err, ErrBusy) {
				delay = 30 * time.Second
			}
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
		}
	}()
	return done
}

func (u *Updater) Check(ctx context.Context) (string, error) {
	return u.update(ctx, true, "", nil)
}

func (u *Updater) Discover(ctx context.Context) error {
	_, err := u.update(ctx, false, "", nil)
	return err
}

func (u *Updater) Install(ctx context.Context, expected string, apply func(string) error) error {
	if !monthPattern.MatchString(expected) || apply == nil {
		return ErrReleaseChanged
	}
	_, err := u.update(ctx, true, expected, apply)
	return err
}

func (u *Updater) update(ctx context.Context, download bool, expected string, apply func(string) error) (string, error) {
	if !u.task.TryLock() {
		return "", ErrBusy
	}
	defer u.task.Unlock()
	if download && u.canInstallUpdates() {
		lock, err := lockUpdate(u.root)
		if err != nil {
			return "", err
		}
		defer lock.Close()
	}
	return u.updateDBIP(ctx, download, expected, apply, nil)
}

func (u *Updater) updateDBIP(ctx context.Context, download bool, expected string, apply func(string) error, newerThan func() string) (string, error) {
	month, artifacts, discoveryErr := u.release(ctx)
	err := discoveryErr
	staged := ""
	applied := false
	if err == nil && download && (newerThan == nil || month > newerThan()) {
		if expected != "" && month != expected {
			err = ErrReleaseChanged
		} else if !u.canInstallUpdates() {
			err = ErrUntrustedUpdate
		} else {
			var previous string
			previous, _, err = readSelection(u.root)
			if err == nil && apply != nil && previous > month {
				err = fmt.Errorf("签名镜像版本早于已选择版本 %s: %w", previous, ErrReleaseChanged)
			}
			if err == nil {
				staged, err = u.stage(ctx, month, artifacts)
			}
			if err == nil && apply != nil && ctx.Err() == nil {
				err = apply(month)
				applied = err == nil
				if applied && previous != month {
					logRetentionError(pruneDBIP(u.root, previous, false))
				}
			}
		}
	}
	// Cancellation cannot undo a successful activation.
	if ctx.Err() != nil && !applied {
		return "", ctx.Err()
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	u.status.LastCheck = time.Now().UTC()
	u.status.Latest = month
	if staged != "" {
		u.status.Staged = staged
	}
	if download && discoveryErr == nil && !errors.Is(err, ErrReleaseChanged) {
		if err != nil {
			u.installError = err.Error()
		} else if applied {
			u.installError = ""
		}
	}
	u.status.Error = u.installError
	if discoveryErr != nil {
		u.status.Error = discoveryErr.Error()
	}
	return month, err
}

func (u *Updater) stage(ctx context.Context, month string, artifacts []artifact) (string, error) {
	if err := pruneDBIP(u.root, month, true); err != nil {
		return "", err
	}
	active, _, err := readSelection(u.root)
	if err != nil {
		return "", err
	}
	destination := filepath.Join(u.root, month)
	previous := filepath.Join(u.root, ".previous-"+month)
	repair := false
	if _, err := os.Stat(destination); err == nil {
		if validateBundle(destination, month) == nil && verifyArtifacts(destination, artifacts) == nil {
			return month, writeDigests(destination, artifacts)
		}
		if month == active && !matchesSavedDigests(destination, artifacts) {
			return "", errors.New("已激活的 DB-IP Lite 月份不能替换为不同内容")
		}
		repair = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	} else if month == active && !matchesSavedDigests(previous, artifacts) {
		return "", errors.New("已激活的 DB-IP Lite 月份不能替换为不同内容")
	}
	if err := os.MkdirAll(u.root, 0700); err != nil {
		return "", err
	}
	stage, err := os.MkdirTemp(u.root, ".pending-dbip-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(stage)
	remaining := int64(maxDBIPBundle)
	for i, db := range databases {
		size, err := u.download(ctx, stage, db, artifacts[i], remaining)
		if err != nil {
			return "", fmt.Errorf("%s：%w", db.kind, err)
		}
		remaining -= size
	}
	if err := validateBundle(stage, month); err != nil {
		return "", err
	}
	if err := writeDigests(stage, artifacts); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := statefile.SyncDirectory(stage); err != nil {
		return "", err
	}
	if repair {
		// Keep any mapped files intact. Move the directory aside only once its replacement is ready.
		if err := os.RemoveAll(previous); err != nil {
			return "", err
		}
		if err := os.Rename(destination, previous); err != nil {
			return "", err
		}
		if err := statefile.SyncDirectory(u.root); err != nil {
			return "", errors.Join(err, os.Rename(previous, destination))
		}
		if err := os.Rename(stage, destination); err != nil {
			return "", errors.Join(err, os.Rename(previous, destination))
		}
		if err := statefile.SyncDirectory(u.root); err != nil {
			return "", err
		}
		// A replacement worker may still have the fallback files mapped.
		_ = os.RemoveAll(previous)
		return month, nil
	}
	if err := os.Rename(stage, destination); err != nil {
		// Another process may have published the same immutable release.
		if validateBundle(destination, month) == nil && verifyArtifacts(destination, artifacts) == nil {
			return month, nil
		}
		return "", err
	}
	return month, statefile.SyncDirectory(u.root)
}

func (u *Updater) release(ctx context.Context) (string, []artifact, error) {
	if u.mirror != nil {
		return u.mirrorRelease(ctx)
	}
	var month string
	var artifacts []artifact
	for _, db := range databases {
		page, err := u.readPage(ctx, "https://db-ip.com/db/download/ip-to-"+db.kind+"-lite")
		if err != nil {
			return "", nil, fmt.Errorf("%s 发布页：%w", db.kind, err)
		}
		version, file, err := officialArtifact(page, db)
		if err != nil {
			return "", nil, err
		}
		if month != "" && month != version {
			return "", nil, errors.New("DB-IP Lite 三个库尚未发布同一月份，等待下次检查")
		}
		month = version
		artifacts = append(artifacts, file)
	}
	return month, artifacts, nil
}

func officialArtifact(page string, db database) (string, artifact, error) {
	result := artifact{}
	start := 0
	var newest string
	for _, link := range pageDownload.FindAllStringSubmatchIndex(page, -1) {
		address := page[link[2]:link[3]]
		prefix := "https://download.db-ip.com/free/dbip-" + db.kind + "-lite-"
		if month, ok := strings.CutPrefix(address, prefix); ok && strings.HasSuffix(month, ".mmdb.gz") {
			month = strings.TrimSuffix(month, ".mmdb.gz")
			checksums := pageDigest.FindAllStringSubmatch(page[start:link[0]], -1)
			if monthPattern.MatchString(month) && len(checksums) == 1 && month > newest {
				newest = month
				result = artifact{address, strings.ToLower(checksums[0][1])}
			}
		}
		start = link[1]
	}
	if newest == "" {
		return "", artifact{}, fmt.Errorf("%s 官方发布页缺少 MMDB 链接或 SHA1 摘要", db.kind)
	}
	return newest, result, nil
}

func (u *Updater) mirrorRelease(ctx context.Context) (string, []artifact, error) {
	page, err := u.readMirrorManifest(ctx, "dbip.json")
	if err != nil {
		return "", nil, err
	}
	var manifest struct {
		Month  string            `json:"month"`
		SHA256 map[string]string `json:"sha256"`
	}
	if err := json.Unmarshal([]byte(page), &manifest); err != nil || !monthPattern.MatchString(manifest.Month) {
		return "", nil, errors.New("地域库镜像清单格式无效")
	}
	artifacts := make([]artifact, 0, len(databases))
	for _, db := range databases {
		name := db.archive(manifest.Month)
		checksum := strings.ToLower(manifest.SHA256[name])
		if !hexSHA256.MatchString(checksum) {
			return "", nil, fmt.Errorf("镜像清单缺少 %s 的 SHA256 摘要", name)
		}
		artifacts = append(artifacts, artifact{u.mirror.JoinPath(name).String(), checksum})
	}
	return manifest.Month, artifacts, nil
}

type downloadResponseError int

func (e downloadResponseError) Error() string {
	return fmt.Sprintf("下载失败（HTTP %d）", e)
}

func (u *Updater) get(ctx context.Context, address string, limit int64) (io.ReadCloser, error) {
	return u.getWithAccept(ctx, address, limit, "")
}

func (u *Updater) getWithAccept(ctx context.Context, address string, limit int64, accept string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	res, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, downloadResponseError(res.StatusCode)
	}
	if res.ContentLength > limit {
		res.Body.Close()
		return nil, fmt.Errorf("下载文件超出大小上限（%d 字节，上限 %d 字节）", res.ContentLength, limit)
	}
	return res.Body, nil
}

func (u *Updater) readPage(ctx context.Context, address string) (string, error) {
	body, err := u.get(ctx, address, maxPage)
	if err != nil {
		return "", err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxPage+1))
	if len(data) > maxPage {
		return "", errors.New("发布清单超出大小上限")
	}
	return string(data), err
}

func (u *Updater) download(ctx context.Context, stage string, db database, source artifact, remaining int64) (int64, error) {
	if remaining <= 0 {
		return 0, errors.New("DB-IP Lite 数据包超出磁盘配额")
	}
	body, err := u.get(ctx, source.url, maxGzip)
	if err != nil {
		return 0, err
	}
	defer body.Close()
	var digest hash.Hash
	switch {
	case hexSHA256.MatchString(source.digest):
		digest = sha256.New()
	case hexSHA1.MatchString(source.digest):
		digest = sha1.New() // DB-IP publishes the SHA1 of the uncompressed MMDB.
	default:
		return 0, errors.New("缺少受支持的下载摘要")
	}
	compressed := &io.LimitedReader{R: body, N: maxGzip + 1}
	archive, err := gzip.NewReader(compressed)
	if err != nil {
		return 0, err
	}
	defer archive.Close()
	file, err := os.OpenFile(filepath.Join(stage, db.name()), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	limit := min(remaining, maxMMDB)
	size, copyErr := io.Copy(io.MultiWriter(file, digest), io.LimitReader(archive, limit+1))
	if copyErr != nil || size > limit || compressed.N == 0 || hex.EncodeToString(digest.Sum(nil)) != source.digest {
		file.Close()
		if copyErr != nil {
			return 0, copyErr
		}
		return 0, errors.New("下载摘要不匹配或文件超出磁盘配额")
	}
	return size, errors.Join(file.Sync(), file.Close())
}

func verifyArtifacts(dir string, artifacts []artifact) error {
	if len(artifacts) != len(databases) {
		return errors.New("地域库摘要数量不匹配")
	}
	for i, db := range databases {
		want := artifacts[i].digest
		var digest hash.Hash
		switch {
		case hexSHA256.MatchString(want):
			digest = sha256.New()
		case hexSHA1.MatchString(want):
			digest = sha1.New()
		default:
			return fmt.Errorf("%s 地域库摘要格式无效", db.kind)
		}
		file, err := os.Open(filepath.Join(dir, db.name()))
		if err != nil {
			return err
		}
		size, readErr := io.Copy(digest, io.LimitReader(file, maxMMDB+1))
		file.Close()
		if readErr != nil {
			return readErr
		}
		if size > maxMMDB || hex.EncodeToString(digest.Sum(nil)) != want {
			return fmt.Errorf("%s 地域库摘要不匹配", db.kind)
		}
	}
	return nil
}

const digestFile = "digests.json"

func matchesSavedDigests(dir string, artifacts []artifact) bool {
	file, err := os.Open(filepath.Join(dir, digestFile))
	if err != nil {
		return false
	}
	defer file.Close()
	var digests []string
	if json.NewDecoder(io.LimitReader(file, 4096)).Decode(&digests) != nil || len(digests) != len(artifacts) {
		return false
	}
	for i, a := range artifacts {
		if digests[i] != a.digest {
			return false
		}
	}
	return true
}

func writeDigests(dir string, artifacts []artifact) error {
	digests := make([]string, len(artifacts))
	for i, source := range artifacts {
		digests[i] = source.digest
	}
	file, err := os.CreateTemp(dir, ".digests-")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(digests)
	if err := errors.Join(err, file.Sync(), file.Close()); err != nil {
		return err
	}
	if err := statefile.Replace(file.Name(), filepath.Join(dir, digestFile)); err != nil {
		return err
	}
	return statefile.SyncDirectory(dir)
}

func verifyBundle(dir, month string) error {
	if err := validateBundle(dir, month); err != nil {
		return err
	}
	file, err := os.Open(filepath.Join(dir, digestFile))
	if err != nil {
		return err
	}
	defer file.Close()
	var digests []string
	if err := json.NewDecoder(io.LimitReader(file, 4096)).Decode(&digests); err != nil {
		return err
	}
	artifacts := make([]artifact, len(digests))
	for i, digest := range digests {
		artifacts[i].digest = digest
	}
	return verifyArtifacts(dir, artifacts)
}

func validateBundle(dir, month string) error {
	for _, db := range databases {
		path := filepath.Join(dir, db.name())
		reader, err := maxminddb.Open(path)
		if err != nil {
			return fmt.Errorf("读取 %s：%w", db.kind, err)
		}
		meta := reader.Metadata
		reader.Close()
		typeOK := strings.EqualFold(meta.DatabaseType, db.typ) ||
			(db.kind == "asn" && strings.EqualFold(meta.DatabaseType, "DBIP-ASN-Lite (compat=GeoLite2-ASN)"))
		if !typeOK || time.Unix(int64(meta.BuildEpoch), 0).UTC().Format("2006-01") != month {
			return fmt.Errorf("%s MMDB 类型或构建月份与发布清单不符（%s，%s）", db.kind, meta.DatabaseType, time.Unix(int64(meta.BuildEpoch), 0).UTC().Format("2006-01"))
		}
	}
	return nil
}

// ActiveBundle resolves the version selected by the operator. The legacy
// files in the data directory remain available as a startup fallback.
func ActiveBundle(dataDir string) (string, error) {
	root := filepath.Join(dataDir, rootName)
	month, _, err := readSelection(root)
	if err != nil || month == "" {
		return "", err
	}
	return selectedBundle(root, month)
}

// LiveBundle resolves a runtime-published selection for overlapping hot-upgrade workers.
// Explicit next-start selections are left for startup to apply.
func LiveBundle(dataDir, currentMonth string) (string, error) {
	root := filepath.Join(dataDir, rootName)
	month, nextStartOnly, err := readSelection(root)
	if err != nil || month == "" || nextStartOnly || month == currentMonth {
		return "", err
	}
	return selectedBundle(root, month)
}

func readSelection(root string) (month string, nextStartOnly bool, err error) {
	file, err := os.Open(filepath.Join(root, "active"))
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	data, err := io.ReadAll(io.LimitReader(file, 33))
	if err := errors.Join(err, file.Close()); err != nil {
		return "", false, err
	}
	month = strings.TrimSpace(string(data))
	if len(data) > 32 || !monthPattern.MatchString(month) {
		return "", false, errors.New("地域库激活版本格式无效")
	}
	// Older binaries publish a plain month and strip trailing whitespace on read.
	return month, string(data) == month+"\n\n", nil
}

func selectedBundle(root, month string) (string, error) {
	dir := filepath.Join(root, month)
	err := verifyBundle(dir, month)
	if errors.Is(err, os.ErrNotExist) {
		previous := filepath.Join(root, ".previous-"+month)
		if verifyBundle(previous, month) == nil {
			return previous, nil
		}
	}
	return dir, err
}

// Activate selects a complete immutable bundle for the next WAF startup.
func Activate(dataDir, month string) error {
	root := filepath.Join(dataDir, rootName)
	lock, err := lockUpdate(root)
	if err != nil {
		return err
	}
	defer lock.Close()
	if month == "legacy" {
		return activate(dataDir, month, true)
	}
	previous, _, err := readSelection(root)
	if err != nil {
		return err
	}
	if err := activate(dataDir, month, true); err != nil {
		return err
	}
	if previous != month {
		logRetentionError(pruneDBIP(root, previous, false))
	}
	return nil
}

// ActivateLive publishes the new bundle for both running and starting workers.
func ActivateLive(dataDir, month string) error {
	return activate(dataDir, month, false)
}

func activate(dataDir, month string, nextStartOnly bool) error {
	if month != "legacy" && !monthPattern.MatchString(month) {
		return errors.New("地域库版本必须为 YYYY-MM 或 legacy")
	}
	root := filepath.Join(dataDir, rootName)
	path := filepath.Join(root, "active")
	if month == "legacy" {
		if err := os.Remove(path); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		confirmSelectionSync(root, statefile.SyncDirectory)
		return nil
	}
	if err := verifyBundle(filepath.Join(root, month), month); err != nil {
		return err
	}
	previous, _, err := readSelection(root)
	if err != nil {
		return err
	}
	temp, err := os.CreateTemp(root, ".active-")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	selection := month
	if nextStartOnly {
		selection += "\n"
	}
	_, err = fmt.Fprintln(temp, selection)
	if err := errors.Join(err, temp.Sync(), temp.Close()); err != nil {
		return err
	}
	if err := publishSelection(temp.Name(), path, statefile.SyncDirectory); err != nil {
		return err
	}
	if previous != month {
		logRetentionError(rememberRollback(root, previous))
	}
	return nil
}

func publishSelection(temp, path string, syncDirectory func(string) error) error {
	root := filepath.Dir(path)
	if err := syncDirectory(root); err != nil {
		return err
	}
	if err := statefile.Replace(temp, path); err != nil {
		return err
	}
	// The rename committed the selection. The caller must switch its live
	// readers even if the filesystem cannot confirm crash durability.
	confirmSelectionSync(root, syncDirectory)
	return nil
}

func confirmSelectionSync(root string, syncDirectory func(string) error) {
	if err := syncDirectory(root); err != nil {
		log.Printf("地域库版本已选择，但无法确认目录持久化: %v", err)
	}
}
