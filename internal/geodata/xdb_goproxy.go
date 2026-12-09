package geodata

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// Verified against lionsoul2014/ip2region commit c1a1fc7d5941760db3f8431dc05c48cf7f0e30a1.
// Keep the Git blob ID as the installed version across official source switches.
const (
	xdbModule        = "github.com/lionsoul2014/ip2region"
	xdbModuleVersion = "v3.18.0+incompatible"
	xdbModuleURL     = "https://goproxy.cn/" + xdbModule + "/@v/" + xdbModuleVersion
	xdbPinnedRaw     = "https://raw.githubusercontent.com/lionsoul2014/ip2region/c1a1fc7d5941760db3f8431dc05c48cf7f0e30a1/data/" + xdbName
	xdbPinnedDigest  = "c3d5915c69816dd3474943f0c826dcc2fd9aa562"
	xdbPinnedSize    = 11122036
	xdbZipSize       = 28841058
	xdbZipSHA256     = "e7a79782015b1d2eecc1b4405c32fa85973f5a91d0c01b5648fc4a91008063f2"
)

func (u *Updater) discoverAcceleratedXDB(ctx context.Context) (xdbRelease, error) {
	primary, cancel := context.WithTimeout(ctx, 7*time.Second)
	release, err := u.discoverGoProxyXDB(primary)
	cancel()
	if err == nil || ctx.Err() != nil {
		return release, err
	}

	req, reqErr := http.NewRequestWithContext(ctx, http.MethodHead, xdbPinnedRaw, nil)
	if reqErr != nil {
		return xdbRelease{}, errors.Join(err, reqErr)
	}
	response, fallbackErr := u.client.Do(req)
	if fallbackErr != nil {
		return xdbRelease{}, errors.Join(err, fallbackErr)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || (response.ContentLength > 0 && response.ContentLength != xdbPinnedSize) {
		return xdbRelease{}, errors.Join(err, fmt.Errorf("官方快照检查失败（HTTP %d 或长度异常）", response.StatusCode))
	}
	return xdbRelease{url: xdbPinnedRaw, digest: xdbPinnedDigest, size: xdbPinnedSize}, nil
}

func (u *Updater) discoverGoProxyXDB(ctx context.Context) (xdbRelease, error) {
	page, err := u.readPage(ctx, xdbModuleURL+".info")
	if err != nil {
		return xdbRelease{}, err
	}
	var info struct{ Version string }
	if json.Unmarshal([]byte(page), &info) != nil || info.Version != xdbModuleVersion {
		return xdbRelease{}, errors.New("goproxy.cn 返回了无效的 ip2region 快照版本")
	}
	return xdbRelease{url: xdbModuleURL + ".zip", digest: xdbPinnedDigest, size: xdbPinnedSize}, nil
}

func (u *Updater) downloadGoProxyXDB(ctx context.Context, root, path string, release xdbRelease) (string, bool, error) {
	body, err := u.get(ctx, release.url, xdbZipSize)
	if err != nil {
		return "", false, err
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, xdbZipSize+1))
	if err != nil {
		return "", false, err
	}
	sum := sha256.Sum256(data)
	if len(data) != xdbZipSize || hex.EncodeToString(sum[:]) != xdbZipSHA256 {
		return "", false, errors.New("ip2region 模块归档长度或 SHA-256 不匹配")
	}
	archive, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return "", false, err
	}
	member, err := archive.Open(xdbModule + "@" + xdbModuleVersion + "/data/" + xdbName)
	if err != nil {
		return "", false, err
	}
	defer member.Close()
	return u.publishXDB(ctx, root, path, release, io.LimitReader(member, release.size+1))
}
