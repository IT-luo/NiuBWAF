package programupdate

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"niubwaf/internal/statefile"
)

const manifestName = "linux-amd64-update.json"
const maxArchive = 128 << 20
const maxBinary = 128 << 20
const officialFeed = "https://github.com/IT-luo/NiuBWAF/releases"

var stable = regexp.MustCompile(`^v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

type releaseManifest struct {
	Platform       string    `json:"platform,omitempty"`
	Version        string    `json:"version"`
	SHA256         string    `json:"sha256"`
	Sequence       uint64    `json:"sequence"`
	IssuedAt       time.Time `json:"issued_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	HotUpgradeFrom []string  `json:"hot_upgrade_from"`
}

func (m releaseManifest) validate() error {
	if !stable.MatchString(m.Version) || !sha256Hex.MatchString(m.SHA256) {
		return errors.New("invalid stable version or archive digest")
	}
	now := time.Now()
	if m.Sequence == 0 || m.IssuedAt.IsZero() || m.IssuedAt.After(now.Add(5*time.Minute)) ||
		!m.ExpiresAt.After(now) || !m.ExpiresAt.After(m.IssuedAt) || m.ExpiresAt.Sub(m.IssuedAt) > 90*24*time.Hour {
		return errors.New("release manifest is expired or has invalid signed freshness metadata")
	}
	for _, from := range m.HotUpgradeFrom {
		if !stable.MatchString(from) || !newer(m.Version, from) {
			return errors.New("invalid hot upgrade source version")
		}
	}
	return nil
}

func newer(candidate, current string) bool {
	a, b := stable.FindStringSubmatch(candidate), stable.FindStringSubmatch(current)
	if a == nil || b == nil {
		return false
	}
	for i := 1; i < len(a); i++ {
		x, _ := strconv.Atoi(a[i])
		y, _ := strconv.Atoi(b[i])
		if x != y {
			return x > y
		}
	}
	return false
}

func (m releaseManifest) canApply(current string) bool {
	for _, from := range m.HotUpgradeFrom {
		if current == from {
			return newer(m.Version, current)
		}
	}
	return false
}

func verifyManifest(body []byte, encoded string, public ed25519.PublicKey) (releaseManifest, error) {
	var manifest releaseManifest
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, body, signature) {
		return manifest, errors.New("release manifest signature verification failed")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&manifest); err != nil {
		return manifest, err
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return manifest, errors.New("unexpected trailing manifest data")
	}
	return manifest, manifest.validate()
}

func extractCandidate(archive []byte, digest string, out io.Writer) error {
	sum := sha256.Sum256(archive)
	if hex.EncodeToString(sum[:]) != digest {
		return errors.New("release archive SHA-256 mismatch")
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return err
	}
	defer gz.Close()
	payload := &io.LimitedReader{R: gz, N: maxBinary + (4 << 20)}
	reader := tar.NewReader(payload)
	found := false
	for {
		entry, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if entry.Name != "niubwaf" {
			continue
		}
		if found || entry.Typeflag != tar.TypeReg || entry.Size <= 0 || entry.Size > maxBinary {
			return errors.New("invalid niubwaf archive member")
		}
		if _, err := io.Copy(out, reader); err != nil {
			return err
		}
		found = true
	}
	if !found || payload.N == 0 {
		return errors.New("missing executable or archive exceeds extraction limit")
	}
	return nil
}

func archiveName(version string) string {
	return "niubwaf-" + version + "-linux-amd64.tar.gz"
}

func readBase64File(path string, size int) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != size {
		return nil, errors.New("invalid Ed25519 key file")
	}
	return key, nil
}

func generateKeyFiles(prefix string) error {
	public, private, err := ed25519.GenerateKey(nil)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(prefix+".key", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, writeErr := fmt.Fprintln(file, base64.StdEncoding.EncodeToString(private))
	if err := errors.Join(writeErr, file.Close()); err != nil {
		return err
	}
	file, err = os.OpenFile(prefix+".pub", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
	if err != nil {
		return err
	}
	_, writeErr = fmt.Fprintln(file, base64.StdEncoding.EncodeToString(public))
	return errors.Join(writeErr, file.Close())
}

func signRelease(version, archive, keyPath, from string, sequence uint64, validFor time.Duration) error {
	metadata, platform := manifestName, ""
	switch filepath.Base(archive) {
	case archiveName(version):
	case windowsArchiveName(version):
		metadata, platform = windowsManifestName, "windows-amd64"
	default:
		return errors.New("unexpected release archive name")
	}
	key, err := readBase64File(keyPath, ed25519.PrivateKeySize)
	if err != nil {
		return err
	}
	file, err := os.Open(archive)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(file, maxArchive+1))
	if err != nil {
		return err
	}
	if n == 0 || n > maxArchive {
		return errors.New("invalid Linux archive size")
	}
	issued := time.Now().UTC().Truncate(time.Second)
	m := releaseManifest{Platform: platform, Version: version, SHA256: hex.EncodeToString(hash.Sum(nil)), Sequence: sequence,
		IssuedAt: issued, ExpiresAt: issued.Add(validFor)}
	if from != "" {
		m.HotUpgradeFrom = strings.Split(from, ",")
	}
	if err := m.validate(); err != nil {
		return err
	}
	body, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	target := filepath.Join(filepath.Dir(archive), metadata)
	if err := os.WriteFile(target, body, 0644); err != nil {
		return err
	}
	return os.WriteFile(target+".sig", []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(key, body))+"\n"), 0644)
}

type AvailableRelease struct {
	Version   string    `json:"version,omitempty"`
	CanApply  bool      `json:"can_apply"`
	Digest    string    `json:"-"`
	Sequence  uint64    `json:"-"`
	ExpiresAt time.Time `json:"-"`
}

func Check(platform string, public ed25519.PublicKey, current string) (AvailableRelease, error) {
	if !ValidSource(platform) || !stable.MatchString(current) {
		return AvailableRelease{}, errors.New("invalid source or current release")
	}
	sources, err := platformSources(platform, officialFeed, "")
	if err != nil {
		return AvailableRelease{}, err
	}
	manifest, err := latestRelease(sources, public)
	if err != nil || !newer(manifest.Version, current) {
		return AvailableRelease{}, err
	}
	return AvailableRelease{Version: manifest.Version, CanApply: manifest.canApply(current), Digest: manifest.SHA256, Sequence: manifest.Sequence, ExpiresAt: manifest.ExpiresAt}, nil
}

func ValidSource(source string) bool {
	return source == "github" || source == "gitee"
}

func ValidVersion(version string) bool { return stable.MatchString(version) }

func ValidDigest(digest string) bool { return sha256Hex.MatchString(digest) }

func IsNewer(candidate, current string) bool {
	return newer(candidate, current)
}

// SigningPublicKey returns the encoded verification key for a publisher key file.
func SigningPublicKey(path string) (string, error) {
	key, err := readBase64File(path, ed25519.PrivateKeySize)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ed25519.PrivateKey(key).Public().(ed25519.PublicKey)), nil
}

func CheckKey(path string) error {
	_, err := readBase64File(path, ed25519.PublicKeySize)
	return err
}

var ErrBuildKey = errors.New("missing or invalid embedded update key")

func ConsoleKey(path, embedded string) (ed25519.PublicKey, error) {
	public, err := base64.StdEncoding.DecodeString(embedded)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return nil, ErrBuildKey
	}
	if path == "" {
		return public, nil
	}
	installed, err := readBase64File(path, ed25519.PublicKeySize)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(public, installed) {
		return nil, errors.New("installed update key differs from embedded key")
	}
	return public, nil
}

func checkOrPrepare(platform, feed, mirror, keyPath, current, output, expected, expectedDigest, floor string, stdout, stderr io.Writer) error {
	if !stable.MatchString(current) {
		return errors.New("current program is not a stable release")
	}
	public, err := readBase64File(keyPath, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	sources, err := platformSources(platform, feed, mirror)
	if err != nil {
		return err
	}
	manifest, err := latestRelease(sources, public)
	if err != nil {
		return err
	}
	if floor != "" {
		if err := advanceReleaseFloor(floor, manifest); err != nil {
			return err
		}
	}
	if expected != "" && (manifest.Version != expected || manifest.SHA256 != expectedDigest) {
		return errors.New("release changed; check again before upgrading")
	}
	if !newer(manifest.Version, current) {
		return nil
	}
	if output == "" {
		return json.NewEncoder(stdout).Encode(struct {
			Version  string `json:"version"`
			CanApply bool   `json:"can_apply"`
		}{manifest.Version, manifest.canApply(current)})
	}
	if !manifest.canApply(current) {
		fmt.Fprintln(stderr, manifest.Version+" requires a manual upgrade from "+current)
		return nil
	}
	archive, err := downloadRelease(sources, manifest)
	if err != nil {
		return err
	}
	if err := manifest.validate(); err != nil {
		return err
	}
	candidate, err := os.OpenFile(output, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		return err
	}
	result := errors.Join(extractCandidate(archive, manifest.SHA256, candidate), candidate.Sync(), candidate.Close())
	if result != nil {
		os.Remove(output)
		return result
	}
	fmt.Fprintln(stdout, manifest.Version)
	return nil
}

// RunFetch verifies update metadata and optionally stages an executable.
func RunFetch(args []string, stdout, stderr io.Writer) error {
	flags := flag.NewFlagSet("program-update-fetch", flag.ContinueOnError)
	flags.SetOutput(stderr)
	platform := flags.String("source", "", "use only github or gitee")
	feed := flags.String("feed", officialFeed, "HTTPS release directory")
	mirror := flags.String("mirror", "", "preferred HTTPS mirror with the same release directory layout")
	key := flags.String("key", "", "file containing the pinned Base64 Ed25519 public key")
	current := flags.String("current", "", "current stable version, including v")
	expected := flags.String("expect", "", "require this exact release version")
	digest := flags.String("expect-sha256", "", "require this signed archive digest")
	floor := flags.String("release-floor", "", "root-owned release high-water mark")
	output := flags.String("prepare", "", "write verified executable to a new file")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || (*expected == "") != (*digest == "") || (*digest != "" && !ValidDigest(*digest)) {
		return errors.New("unexpected program update arguments")
	}
	return checkOrPrepare(*platform, *feed, *mirror, *key, *current, *output, *expected, *digest, *floor, stdout, stderr)
}

// RunPublisher prepares signed release metadata in the publisher environment.
func RunPublisher(args []string, stderr io.Writer) error {
	flags := flag.NewFlagSet("serviceupdate", flag.ContinueOnError)
	flags.SetOutput(stderr)
	signingKey := flags.String("signing-key", "", "file containing the Base64 Ed25519 private key")
	version := flags.String("version", "", "stable release to sign")
	archive := flags.String("archive", "", "Linux archive to sign")
	from := flags.String("hot-upgrade-from", "", "comma-separated source versions verified for hot upgrade")
	generate := flags.String("generate-key", "", "create a publisher key pair at prefix.key and prefix.pub")
	sequence := flags.Uint64("sequence", 0, "increasing release sequence shared by all platforms")
	validFor := flags.Duration("valid-for", 30*24*time.Hour, "signed manifest validity, up to 2160h")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 0 || (*generate == "") == (*signingKey == "") {
		return errors.New("specify either -generate-key or -signing-key")
	}
	if *generate != "" {
		return generateKeyFiles(*generate)
	}
	return signRelease(*version, *archive, *signingKey, *from, *sequence, *validFor)
}

type ReleaseFloor struct {
	Sequence uint64 `json:"sequence"`
	Version  string `json:"version"`
	Digest   string `json:"sha256"`
}

// Accepts rejects an older publication or an archive substituted under an observed version.
func (previous ReleaseFloor) Accepts(next ReleaseFloor) bool {
	if previous.Sequence == 0 || !ValidVersion(previous.Version) || !ValidDigest(previous.Digest) {
		return false
	}
	return next.Sequence >= previous.Sequence &&
		(next.Version == previous.Version || (next.Sequence > previous.Sequence && newer(next.Version, previous.Version))) &&
		(next.Version != previous.Version || next.Digest == previous.Digest)
}

// advanceReleaseFloor runs under the updater's root-owned lock.
func advanceReleaseFloor(path string, manifest releaseManifest) error {
	data, err := os.ReadFile(path)
	if err == nil {
		var previous ReleaseFloor
		if json.Unmarshal(data, &previous) != nil || previous.Sequence == 0 ||
			!ValidVersion(previous.Version) || !ValidDigest(previous.Digest) {
			return errors.New("invalid stored release high-water mark")
		}
		if !previous.Accepts(ReleaseFloor{manifest.Sequence, manifest.Version, manifest.SHA256}) {
			return errors.New("signed release is older than or conflicts with the stored high-water mark")
		}
		if manifest.Sequence == previous.Sequence {
			return nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	dir := filepath.Dir(path)
	temp, err := os.CreateTemp(dir, ".release-floor-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	data, err = json.Marshal(ReleaseFloor{manifest.Sequence, manifest.Version, manifest.SHA256})
	if err != nil {
		temp.Close()
		return err
	}
	_, err = temp.Write(data)
	if err = errors.Join(err, temp.Sync(), temp.Close()); err != nil {
		return err
	}
	if err := statefile.Replace(temp.Name(), path); err != nil {
		return err
	}
	return statefile.SyncDirectory(dir)
}
