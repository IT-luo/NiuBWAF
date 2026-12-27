// Command release builds the official Windows and Linux archives from the repository root.
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"niubwaf/internal/installstats"
	"niubwaf/internal/programupdate"
)

const officialReportURL = installstats.DefaultReportURL
const officialReportLinkValue = installstats.ReleaseReportURLPrefix + officialReportURL

var releaseVersion = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+-]{0,63}$`)

func main() {
	version := flag.String("version", "", "version to embed in both official builds")
	out := flag.String("out", "", "new directory for both archives and SHA256SUMS")
	key := flag.String("update-signing-key", "", "Ed25519 private key for the Linux and Windows update manifests")
	sequence := flag.Uint64("update-sequence", 0, "increasing sequence for signed updates")
	from := flag.String("hot-upgrade-from", "", "comma-separated versions verified for Linux hot upgrade")
	windowsFrom := flag.String("windows-upgrade-from", "", "comma-separated versions verified for Windows service upgrade")
	flag.Parse()
	if (*key == "") != (*sequence == 0) || (*key == "" && (*from != "" || *windowsFrom != "")) {
		fmt.Fprintln(os.Stderr, "更新签名需要同时指定 -update-signing-key 和 -update-sequence")
		os.Exit(2)
	}
	if err := packageRelease(*version, *out, *key, *sequence, *from, *windowsFrom); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func cleanReleaseRevision() (string, error) {
	status, err := exec.Command("git", "status", "--porcelain", "--untracked-files=normal").Output()
	if err != nil {
		return "", fmt.Errorf("无法检查发行源码工作区: %w", err)
	}
	if len(bytes.TrimSpace(status)) != 0 {
		return "", errors.New("发行包必须从干净的 Git 工作区构建")
	}
	revision, err := exec.Command("git", "rev-parse", "--verify", "HEAD").Output()
	if err != nil {
		return "", fmt.Errorf("无法确认发行源码提交: %w", err)
	}
	return string(bytes.TrimSpace(revision)), nil
}

func packageRelease(version, output, key string, sequence uint64, linuxFrom, windowsFrom string) error {
	if !releaseVersion.MatchString(version) || output == "" {
		return errors.New("请指定有效的 -version 和用于存放发行包的新目录 -out")
	}
	if programupdate.ValidVersion(version) && (key == "" || sequence == 0) {
		return errors.New("正式版本必须同时生成 Linux 和 Windows 的更新签名，请指定签名密钥和发布序号")
	}
	revision, err := cleanReleaseRevision()
	if err != nil {
		return err
	}
	installer, err := os.ReadFile("install.sh")
	if err != nil {
		return fmt.Errorf("读取 Linux 安装器: %w", err)
	}
	installer = bytes.ReplaceAll(installer, []byte("\r\n"), []byte("\n"))
	output = filepath.Clean(output)
	if err := os.MkdirAll(filepath.Dir(output), 0755); err != nil {
		return err
	}
	lock := output + ".lock"
	if err := os.Mkdir(lock, 0700); err != nil {
		return fmt.Errorf("无法锁定发行目录 %s: %w", output, err)
	}
	defer os.Remove(lock)
	if _, err := os.Lstat(output); !errors.Is(err, os.ErrNotExist) {
		if err != nil {
			return err
		}
		return fmt.Errorf("发行目录已存在：%s", output)
	}
	if err := runReleaseTests(); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(filepath.Dir(output), ".niubwaf-release-")
	if err != nil {
		return err
	}
	// This private staging directory owns every partial artifact, including
	// manifests that the signer may leave behind if it exits midway.
	defer os.RemoveAll(stage)

	flags := "-s -w -X main.version=" + version +
		" -X niubwaf/internal/installstats.OfficialReportURL=" + officialReportLinkValue
	var sums bytes.Buffer
	if err := writeReleaseAsset(stage, "SOURCE_COMMIT", []byte(revision+"\n"), 0644, &sums); err != nil {
		return err
	}
	if err := writeReleaseAsset(stage, "install.sh", installer, 0755, &sums); err != nil {
		return err
	}
	if key != "" {
		public, err := programupdate.SigningPublicKey(key)
		if err != nil {
			return err
		}
		flags += " -X main.programUpdatePublicKey=" + public
		if err := writeReleaseAsset(stage, "program-update.pub", []byte(public+"\n"), 0644, &sums); err != nil {
			return err
		}
	}
	targets := []struct {
		os, executable, extension string
	}{
		{"linux", "niubwaf", ".tar.gz"},
		{"windows", "niubwaf.exe", ".zip"},
	}
	packedAt := time.Now().UTC().Truncate(time.Second)
	for _, target := range targets {
		binary := filepath.Join(stage, target.executable)
		build := exec.Command("go", "build", "-trimpath", "-ldflags", flags, "-o", binary, ".")
		build.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+target.os, "GOARCH=amd64", "GOAMD64=v1")
		build.Stdout, build.Stderr = os.Stdout, os.Stderr
		if err := build.Run(); err != nil {
			return fmt.Errorf("%s/amd64 构建失败: %w", target.os, err)
		}
		if err := verifyTarget(binary, target.os); err != nil {
			return err
		}
		data, err := os.ReadFile(binary)
		if err != nil {
			return err
		}
		if err := verifyReportURL(binary, data); err != nil {
			return err
		}
		if err := verifyReleaseFeatures(binary, target.os, data); err != nil {
			return err
		}
		name := "niubwaf-" + version + "-" + target.os + "-amd64" + target.extension
		archive := filepath.Join(stage, name)
		if err := writeArchive(archive, target.executable, data, target.os == "windows", packedAt); err != nil {
			return err
		}
		if err := os.Remove(binary); err != nil {
			return err
		}
		packed, err := os.ReadFile(archive)
		if err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(packed), name)
		fmt.Printf("%s 已校验平台、装机上报地址及必备功能\n", name)
	}
	if key != "" {
		if err := writeSignedUpdates(stage, version, key, sequence, linuxFrom, windowsFrom, &sums); err != nil {
			return err
		}
	}
	checksums := filepath.Join(stage, "SHA256SUMS")
	if err := os.WriteFile(checksums, sums.Bytes(), 0644); err != nil {
		return err
	}
	if err := os.Chmod(stage, 0755); err != nil {
		return err
	}
	current, err := cleanReleaseRevision()
	if err != nil {
		return err
	}
	if current != revision {
		return errors.New("打包期间源码提交已变更，请重新构建")
	}
	return os.Rename(stage, output)
}

func writeReleaseAsset(dir, name string, body []byte, mode os.FileMode, sums *bytes.Buffer) error {
	if err := os.WriteFile(filepath.Join(dir, name), body, mode); err != nil {
		return err
	}
	fmt.Fprintf(sums, "%x  %s\n", sha256.Sum256(body), name)
	return nil
}

func runReleaseTests() error {
	tests, err := filepath.Glob(filepath.Join("test", "*.test.cjs"))
	if err != nil {
		return fmt.Errorf("查找管理台回归测试失败: %w", err)
	}
	if len(tests) == 0 {
		return errors.New("未找到管理台回归测试，请从完整的 NiuB WAF 源码目录打包")
	}
	for _, args := range [][]string{{"go", "test", "./..."}, append([]string{"node", "--test"}, tests...)} {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("发行回归测试失败（%s test）：%w", args[0], err)
		}
	}
	return nil
}

func verifyReleaseFeatures(path, platform string, binary []byte) error {
	// Check markers from the embedded console, schema and runtime entry points.
	// The behavior behind those entry points is covered by the regression suites.
	type requiredFeature struct {
		name    string
		markers []string
	}
	features := []requiredFeature{
		{"站点 CC 自动封禁", []string{`id="f-cc-ban-mode"`, "/api/logs/cc-ban", "CREATE TABLE IF NOT EXISTS site_cc_bans ("}},
		{"程序更新", []string{"/api/program-update"}},
		{"数据备份和配置历史", []string{"/api/backups", "/api/runtime-versions"}},
		{"站点和安全运营", []string{"/api/upstreams", "/api/ip-policy", "/api/events", "/api/geo-data/check"}},
		{"站点域名和静态源站", []string{`id="f-domain-aliases"`, "static://"}},
	}
	if platform == "windows" {
		features = append(features, requiredFeature{"Windows 原生服务和网页升级", []string{"-service-run", "-service-update", "windows-amd64-update.json", "NiuBWAF-Program-Update", "-verify-update"}})
	} else if platform == "linux" {
		features = append(features, requiredFeature{"Linux 网页升级任务分发", []string{"program-update-dispatch", "niubwaf-program-update-dispatch.timer", "niubwaf-program-update-recover.service"}})
	}
	for _, feature := range features {
		for _, marker := range feature.markers {
			if !bytes.Contains(binary, []byte(marker)) {
				return fmt.Errorf("发行产物 %s 缺少%s的构建标识 %q", path, feature.name, marker)
			}
		}
	}
	return nil
}

func writeSignedUpdates(stage, version, key string, sequence uint64, linuxFrom, windowsFrom string, sums *bytes.Buffer) error {
	for _, target := range []struct {
		platform, extension, from string
	}{
		{"linux-amd64", ".tar.gz", linuxFrom},
		{"windows-amd64", ".zip", windowsFrom},
	} {
		archive := filepath.Join(stage, "niubwaf-"+version+"-"+target.platform+target.extension)
		args := []string{"-signing-key", key, "-version", version, "-archive", archive,
			"-sequence", strconv.FormatUint(sequence, 10), "-hot-upgrade-from", target.from}
		if err := programupdate.RunPublisher(args, os.Stderr); err != nil {
			return fmt.Errorf("签发 %s 更新清单: %w", target.platform, err)
		}
		manifest := target.platform + "-update.json"
		for _, name := range []string{manifest, manifest + ".sig"} {
			data, err := os.ReadFile(filepath.Join(stage, name))
			if err != nil {
				return err
			}
			fmt.Fprintf(sums, "%x  %s\n", sha256.Sum256(data), name)
		}
	}
	return nil
}

func verifyTarget(path, osName string) error {
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取构建信息 %s: %w", path, err)
	}
	var goos, goarch, goamd64 string
	for _, setting := range info.Settings {
		switch setting.Key {
		case "GOOS":
			goos = setting.Value
		case "GOARCH":
			goarch = setting.Value
		case "GOAMD64":
			goamd64 = setting.Value
		}
	}
	if goos != osName || goarch != "amd64" || goamd64 != "v1" {
		return fmt.Errorf("发行产物 %s 平台不符：%s/%s %s", path, goos, goarch, goamd64)
	}
	return nil
}

func verifyReportURL(path string, binary []byte) error {
	if !bytes.Contains(binary, []byte(officialReportLinkValue+"\x00")) {
		return fmt.Errorf("发行产物 %s 缺少链接时写入的官方装机上报地址", path)
	}
	return nil
}

func writeArchive(path, executable string, payload []byte, windows bool, packedAt time.Time) (err error) {
	type entry struct {
		name string
		data []byte
		mode int64
	}
	entries := []entry{{name: executable, data: payload, mode: 0755}}
	for _, name := range []string{"LICENSE", "LOCAL-CHANGES.md"} {
		data, err := os.ReadFile(filepath.Join("third_party", "coraza-v3.9.0", name))
		if err != nil {
			return err
		}
		entries = append(entries, entry{name: "licenses/coraza/" + name, data: data, mode: 0644})
	}

	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, file.Close()) }()

	if windows {
		archive := zip.NewWriter(file)
		defer func() { err = errors.Join(err, archive.Close()) }()
		for _, entry := range entries {
			header := &zip.FileHeader{Name: entry.name, Method: zip.Deflate, Modified: packedAt}
			header.SetMode(os.FileMode(entry.mode))
			writer, err := archive.CreateHeader(header)
			if err != nil {
				return err
			}
			if _, err := writer.Write(entry.data); err != nil {
				return err
			}
		}
		return nil
	}
	compressed := gzip.NewWriter(file)
	defer func() { err = errors.Join(err, compressed.Close()) }()
	archive := tar.NewWriter(compressed)
	defer func() { err = errors.Join(err, archive.Close()) }()
	for _, entry := range entries {
		if err := archive.WriteHeader(&tar.Header{Name: entry.name, Mode: entry.mode, Size: int64(len(entry.data)), ModTime: packedAt}); err != nil {
			return err
		}
		if _, err := archive.Write(entry.data); err != nil {
			return err
		}
	}
	return nil
}
