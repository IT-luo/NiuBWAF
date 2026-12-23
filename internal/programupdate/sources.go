package programupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"time"
)

const (
	giteeFeed       = "https://gitee.com/dklwj/NiuBWAF/releases"
	metadataTimeout = 12 * time.Second
	downloadTimeout = 6 * time.Minute
)

type releaseSource struct {
	base   *url.URL
	client *http.Client
	gitee  bool
}

var (
	ErrReleaseUnavailable = errors.New("stable signed release unavailable")
	ErrReleaseAccess      = errors.New("cannot access release source")
	ErrReleaseUnverified  = errors.New("release metadata rejected")
)

func newReleaseSource(address string) (releaseSource, error) {
	return newSource(address, false)
}

func newSource(address string, gitee bool) (releaseSource, error) {
	base, err := url.Parse(address)
	if err != nil || base.Scheme != "https" || base.Host == "" || base.User != nil || base.RawQuery != "" ||
		base.ForceQuery || base.Fragment != "" {
		return releaseSource{}, errors.New("release feed must be an HTTPS directory")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.ResponseHeaderTimeout = metadataTimeout
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			githubAsset := base.Host == "github.com" && req.URL.Host == "release-assets.githubusercontent.com"
			giteeAsset := gitee && req.URL.Host == "foruda.gitee.com"
			if len(via) >= 5 || req.URL.Scheme != "https" || req.URL.User != nil || (req.URL.Host != base.Host && !githubAsset && !giteeAsset) {
				return errors.New("unexpected release download redirect")
			}
			return nil
		},
	}
	return releaseSource{base: base, client: client, gitee: gitee}, nil
}

func configuredSources(official, mirror string) ([]releaseSource, error) {
	primary, err := newReleaseSource(official)
	if err != nil {
		return nil, err
	}
	if mirror == "" {
		return []releaseSource{primary}, nil
	}
	preferred, err := newReleaseSource(mirror)
	if err != nil {
		return nil, fmt.Errorf("mirror: %w", err)
	}
	if preferred.base.String() == primary.base.String() {
		return []releaseSource{primary}, nil
	}
	return []releaseSource{preferred, primary}, nil
}

// Explicit choices only contact the chosen platform. The empty mode preserves
// the previous optional mirror configuration for existing installations.
func platformSources(platform, feed, mirror string) ([]releaseSource, error) {
	switch platform {
	case "":
		return configuredSources(feed, mirror)
	case "github":
		if address := os.Getenv("NIUBWAF_TEST_RELEASE_FEED"); address != "" {
			target, err := url.Parse(address)
			if err != nil || !net.ParseIP(target.Hostname()).IsLoopback() {
				return nil, errors.New("test release feed must use a loopback IP")
			}
			return configuredSources(address, "")
		}
		return configuredSources(officialFeed, "")
	case "gitee":
		source, err := newSource(giteeFeed, true)
		if err != nil {
			return nil, err
		}
		return []releaseSource{source}, nil
	default:
		return nil, fmt.Errorf("unsupported update source %q: choose github or gitee", platform)
	}
}

func (source releaseSource) giteeTag(ctx context.Context) (string, error) {
	body, err := source.fetch(ctx, source.base.ResolveReference(&url.URL{
		Path: "/api/v5/repos/dklwj/NiuBWAF/releases/latest",
	}), 256<<10)
	if err != nil {
		return "", err
	}
	var release struct {
		Tag        string `json:"tag_name"`
		Draft      bool   `json:"draft"`
		Prerelease bool   `json:"prerelease"`
	}
	if err := json.Unmarshal(body, &release); err != nil {
		return "", fmt.Errorf("%w: invalid Gitee release metadata: %w", ErrReleaseUnverified, err)
	}
	if release.Draft || release.Prerelease || !stable.MatchString(release.Tag) {
		return "", fmt.Errorf("%w: latest Gitee release is not stable", ErrReleaseUnavailable)
	}
	return release.Tag, nil
}

func (source releaseSource) fetch(ctx context.Context, address *url.URL, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address.String(), nil)
	if err != nil {
		return nil, err
	}
	res, err := source.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReleaseAccess, err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		kind := ErrReleaseAccess
		if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusGone {
			kind = ErrReleaseUnavailable
		}
		return nil, fmt.Errorf("%w: HTTP %d", kind, res.StatusCode)
	}
	if res.ContentLength > limit {
		return nil, fmt.Errorf("%w: release download exceeds size limit", ErrReleaseUnverified)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: release download exceeds size limit", ErrReleaseUnverified)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrReleaseAccess, err)
	}
	return data, nil
}

func (source releaseSource) latest(public ed25519.PublicKey) (releaseManifest, error) {
	return source.latestArtifact(public, manifestName, "")
}

func (source releaseSource) latestArtifact(public ed25519.PublicKey, metadata, platform string) (releaseManifest, error) {
	ctx, cancel := context.WithTimeout(context.Background(), metadataTimeout)
	defer cancel()
	latest := source.base.JoinPath("latest", "download")
	var tag string
	if source.gitee {
		var err error
		tag, err = source.giteeTag(ctx)
		if err != nil {
			return releaseManifest{}, err
		}
		latest = source.base.JoinPath("download", tag)
	}
	body, err := source.fetch(ctx, latest.JoinPath(metadata), 16<<10)
	if err != nil {
		return releaseManifest{}, err
	}
	sig, err := source.fetch(ctx, latest.JoinPath(metadata+".sig"), 256)
	if err != nil {
		return releaseManifest{}, err
	}
	manifest, err := verifyManifest(body, string(sig), public)
	if err != nil {
		return releaseManifest{}, fmt.Errorf("%w: %w", ErrReleaseUnverified, err)
	}
	if manifest.Platform != platform {
		return releaseManifest{}, fmt.Errorf("%w: unexpected manifest platform", ErrReleaseUnverified)
	}
	if tag != "" && manifest.Version != tag {
		return releaseManifest{}, fmt.Errorf("%w: signed version does not match Gitee release tag", ErrReleaseUnverified)
	}
	return manifest, nil
}

func latestRelease(sources []releaseSource, public ed25519.PublicKey) (releaseManifest, error) {
	type result struct {
		manifest releaseManifest
		err      error
	}
	results := make(chan result, len(sources))
	for _, source := range sources {
		go func() {
			manifest, err := source.latest(public)
			if err != nil {
				err = fmt.Errorf("%s: %w", source.base.Host, err)
			}
			results <- result{manifest, err}
		}()
	}
	var selected releaseManifest
	var lastError error
	for range sources {
		outcome := <-results
		if outcome.err != nil {
			lastError = errors.Join(lastError, outcome.err)
			continue
		}
		manifest := outcome.manifest
		if selected.Version == manifest.Version &&
			(selected.Sequence != manifest.Sequence || selected.SHA256 != manifest.SHA256 || !slices.Equal(selected.HotUpgradeFrom, manifest.HotUpgradeFrom)) {
			return releaseManifest{}, errors.New("release sources disagree about the same signed version")
		}
		if selected.Version == "" || newer(manifest.Version, selected.Version) {
			selected = manifest
		}
	}
	if selected.Version == "" {
		return selected, lastError
	}
	return selected, nil
}

func downloadRelease(sources []releaseSource, manifest releaseManifest) ([]byte, error) {
	return downloadArtifact(sources, manifest, archiveName(manifest.Version))
}

func downloadArtifact(sources []releaseSource, manifest releaseManifest, name string) ([]byte, error) {
	var failures error
	for _, source := range sources {
		address := source.base.JoinPath("download", manifest.Version, name)
		ctx, cancel := context.WithTimeout(context.Background(), downloadTimeout)
		data, err := source.fetch(ctx, address, maxArchive)
		cancel()
		if err == nil {
			if fmt.Sprintf("%x", sha256.Sum256(data)) == manifest.SHA256 {
				fmt.Fprintln(os.Stderr, "Verified release download from "+source.base.Host)
				return data, nil
			}
			err = errors.New("archive SHA-256 mismatch")
		}
		fmt.Fprintf(os.Stderr, "Release download from %s failed\n", source.base.Host)
		failures = errors.Join(failures, fmt.Errorf("%s: %w", source.base.Host, err))
	}
	return nil, failures
}
