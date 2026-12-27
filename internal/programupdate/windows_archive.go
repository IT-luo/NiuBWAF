package programupdate

import (
	"archive/zip"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

const windowsManifestName = "windows-amd64-update.json"

func windowsArchiveName(version string) string {
	return "niubwaf-" + version + "-windows-amd64.zip"
}

func extractWindowsCandidate(archive []byte, digest string, out io.Writer) error {
	if fmt.Sprintf("%x", sha256.Sum256(archive)) != digest {
		return errors.New("release archive SHA-256 mismatch")
	}
	reader, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		return err
	}
	var candidate *zip.File
	for _, member := range reader.File {
		if member.Name != "niubwaf.exe" {
			continue
		}
		if candidate != nil || !member.Mode().IsRegular() || member.UncompressedSize64 == 0 || member.UncompressedSize64 > maxBinary {
			return errors.New("invalid niubwaf.exe archive member")
		}
		candidate = member
	}
	if candidate == nil {
		return errors.New("release does not contain niubwaf.exe")
	}
	binary, err := candidate.Open()
	if err != nil {
		return err
	}
	defer binary.Close()
	n, err := io.Copy(out, io.LimitReader(binary, maxBinary+1))
	if err == nil && uint64(n) != candidate.UncompressedSize64 {
		err = errors.New("release executable size mismatch")
	}
	return err
}

func CheckWindows(source string, public ed25519.PublicKey, current string) (AvailableRelease, error) {
	manifest, _, err := windowsRelease(source, public, current)
	if err != nil || !newer(manifest.Version, current) {
		return AvailableRelease{}, err
	}
	return AvailableRelease{Version: manifest.Version, CanApply: manifest.canApply(current), Digest: manifest.SHA256,
		Sequence: manifest.Sequence, ExpiresAt: manifest.ExpiresAt}, nil
}

func PrepareWindows(source string, public ed25519.PublicKey, current, target, digest string, out io.Writer) error {
	manifest, sources, err := windowsRelease(source, public, current)
	if err != nil {
		return err
	}
	if manifest.Version != target || manifest.SHA256 != digest || !manifest.canApply(current) {
		return errors.New("signed Windows update changed; check again")
	}
	archive, err := downloadArtifact(sources, manifest, windowsArchiveName(target))
	if err != nil {
		return err
	}
	if err := manifest.validate(); err != nil {
		return err
	}
	return extractWindowsCandidate(archive, digest, out)
}

func windowsRelease(source string, public ed25519.PublicKey, current string) (releaseManifest, []releaseSource, error) {
	if !ValidSource(source) || !ValidVersion(current) {
		return releaseManifest{}, nil, errors.New("invalid source or current release")
	}
	sources, err := platformSources(source, officialFeed, "")
	if err != nil {
		return releaseManifest{}, nil, err
	}
	manifest, err := sources[0].latestArtifact(public, windowsManifestName, "windows-amd64")
	return manifest, sources, err
}
