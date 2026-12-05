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
	key := flag.String("update-signing-key", "", "Ed25519 private key for the Linux update manifest")
	sequence := flag.Uint64("update-sequence", 0, "increasing sequence for signed updates")
	from := flag.String("hot-upgrade-from", "", "comma-separated versions verified for hot upgrade")
	flag.Parse()
	if (*key == "") != (*sequence == 0) || (*key == "" && *from != "") {
		fmt.Fprintln(os.Stderr, "更新签名需要同时指定 -update-signing-key 和 -update-sequence")
		os.Exit(2)
	}
	if err := packageRelease(*version, *out, *key, *sequence, *from); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func packageRelease(version, output, key string, sequence uint64, from string) error {
	if !releaseVersion.MatchString(version) || output == "" {
		return errors.New("请指定有效的 -version 和用于存放发行包的新目录 -out")
	}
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
	stage, err := os.MkdirTemp(filepath.Dir(output), ".niubwaf-release-")
	if err != nil {
		return err
	}
	defer os.Remove(stage)

	flags := "-s -w -X main.version=" + version +
		" -X niubwaf/internal/installstats.OfficialReportURL=" + officialReportLinkValue
	if key != "" {
		public, err := programupdate.SigningPublicKey(key)
		if err != nil {
			return err
		}
		flags += " -X main.programUpdatePublicKey=" + public
	}
	targets := []struct {
		os, executable, extension string
	}{
		{"linux", "niubwaf", ".tar.gz"},
		{"windows", "niubwaf.exe", ".zip"},
	}
	packedAt := time.Now().UTC().Truncate(time.Second)
	var sums bytes.Buffer
	for _, target := range targets {
		binary := filepath.Join(stage, target.executable)
		defer os.Remove(binary)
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
		name := "niubwaf-" + version + "-" + target.os + "-amd64" + target.extension
		archive := filepath.Join(stage, name)
		defer os.Remove(archive)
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
		fmt.Printf("%s 已验证装机上报地址\n", name)
	}
	if key != "" {
		archive := filepath.Join(stage, "niubwaf-"+version+"-linux-amd64.tar.gz")
		args := []string{"-signing-key", key, "-version", version, "-archive", archive,
			"-sequence", strconv.FormatUint(sequence, 10), "-hot-upgrade-from", from}
		if err := programupdate.RunPublisher(args, os.Stderr); err != nil {
			return fmt.Errorf("签发更新清单: %w", err)
		}
	}
	checksums := filepath.Join(stage, "SHA256SUMS")
	defer os.Remove(checksums)
	if err := os.WriteFile(checksums, sums.Bytes(), 0644); err != nil {
		return err
	}
	if err := os.Chmod(stage, 0755); err != nil {
		return err
	}
	return os.Rename(stage, output)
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
		data, err := os.ReadFile(filepath.Join("third_party", "coraza", name))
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
