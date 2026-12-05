package geodata

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
)

var ErrUntrustedUpdate = errors.New("安装 IP 离线库需要配置签名镜像和可信公钥")

// NewWithPublicKey pins an Ed25519 public key distributed independently of the
// mirror. The same key verifies the DB-IP Lite and ip2region manifests.
func NewWithPublicKey(dataDir, mirror, encodedKey string) (*Updater, error) {
	u, err := New(dataDir, mirror)
	if err != nil || encodedKey == "" {
		return u, err
	}
	key, err := base64.StdEncoding.DecodeString(encodedKey)
	if err != nil || len(key) != ed25519.PublicKeySize || u.mirror == nil {
		return nil, errors.New("地域库更新公钥必须是 Base64 编码的 Ed25519 公钥，并配置 HTTPS 镜像")
	}
	u.publicKey = ed25519.PublicKey(key)
	return u, nil
}

func (u *Updater) readMirrorManifest(ctx context.Context, name string) (string, error) {
	page, err := u.readPage(ctx, u.mirror.JoinPath(name).String())
	if err != nil || len(u.publicKey) == 0 {
		return page, err
	}
	const maxSignature = 256
	body, err := u.get(ctx, u.mirror.JoinPath(name+".sig").String(), maxSignature)
	if err != nil {
		return "", fmt.Errorf("%s 签名读取失败: %w", name, err)
	}
	defer body.Close()
	data, err := io.ReadAll(io.LimitReader(body, maxSignature+1))
	if err != nil || len(data) > maxSignature {
		return "", fmt.Errorf("%s 签名无法读取或超出限制", name)
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || !ed25519.Verify(u.publicKey, []byte(page), signature) {
		return "", fmt.Errorf("%s 签名校验失败", name)
	}
	return page, nil
}
