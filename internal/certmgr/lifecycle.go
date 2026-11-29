package certmgr

import (
	"context"
	"crypto"
	"crypto/tls"
	"database/sql"
	"errors"
	"log"
	"math"
	"time"

	"github.com/go-acme/lego/v4/lego"
	"golang.org/x/crypto/acme"
	"niubwaf/internal/store"
)

var ErrRevocationFailed = errors.New("未能确认 CA 已吊销证书，请稍后重试")

func (m *Manager) DeleteAccount(id int64) error {
	result, err := m.db.Exec(`DELETE FROM dns_certificate_accounts WHERE id=?
		AND NOT EXISTS (SELECT 1 FROM managed_certificates WHERE account_id=?)`, id, id)
	return affected(result, err, "DNS 账号不存在或仍有证书使用该账号，请先删除相关证书")
}

func (m *Manager) DeleteCertificate(id int64) error {
	result, err := m.db.Exec(`DELETE FROM managed_certificates WHERE id=?
		AND (lease='' OR CASE WHEN status='revoking' THEN revoke_lease_until ELSE next_attempt END<=?)
		AND NOT EXISTS (SELECT 1 FROM managed_certificate_sites WHERE certificate_id=?)`, id, time.Now().Unix(), id)
	return affected(result, err, "证书不存在、任务正在执行或站点仍在使用该证书，请先换绑或解绑")
}

func (m *Manager) Revoke(ctx context.Context, id int64) error {
	now := time.Now()
	lease := store.RandToken()
	var staging bool
	var certPEM, keyPEM string
	// Older workers inspect only next_attempt. Keep revocation out of their renewal queue.
	err := m.db.QueryRowContext(ctx, `UPDATE managed_certificates SET status='revoking',lease=?,next_attempt=?,revoke_lease_until=?,last_error=''
		WHERE id=? AND status<>'revoked' AND cert_pem<>''
		AND (lease='' OR CASE WHEN status='revoking' THEN revoke_lease_until ELSE next_attempt END<=?)
		AND NOT EXISTS (SELECT 1 FROM managed_certificate_sites WHERE certificate_id=?)
		RETURNING staging,cert_pem,key_pem`, lease, int64(math.MaxInt64), now.Add(time.Minute).Unix(), id, now.Unix(), id).
		Scan(&staging, &certPEM, &keyPEM)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("证书未签发、已吊销、任务正在执行或站点仍在使用该证书，请先换绑或解绑")
	}
	if err != nil {
		return err
	}
	revokeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := m.revoke(revokeCtx, staging, certPEM, keyPEM); err != nil {
		log.Printf("托管证书 %d 吊销失败: %v", id, err)
		// The CA may have accepted the request before the connection failed.
		result, saveErr := m.db.Exec(`UPDATE managed_certificates SET lease='',revoke_lease_until=0,last_error=? WHERE id=? AND lease=?`,
			ErrRevocationFailed.Error(), id, lease)
		if err := affected(result, saveErr, "证书吊销状态已变化，请刷新后查看"); err != nil {
			return err
		}
		return ErrRevocationFailed
	}
	result, err := m.db.Exec(`UPDATE managed_certificates SET status='revoked',lease='',revoke_lease_until=0,last_error='',
		cert_pem='',key_pem='',account_key=X'' WHERE id=? AND lease=?`, id, lease)
	return affected(result, err, "CA 已确认吊销，请刷新后核对本地证书状态")
}

func revokeACME(ctx context.Context, staging bool, certPEM, keyPEM string) error {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return err
	}
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return errors.New("证书私钥不支持签名")
	}
	directory := lego.LEDirectoryProduction
	if staging {
		directory = lego.LEDirectoryStaging
	}
	client := &acme.Client{DirectoryURL: directory}
	return client.RevokeCert(ctx, signer, pair.Certificate[0], acme.CRLReasonUnspecified)
}
