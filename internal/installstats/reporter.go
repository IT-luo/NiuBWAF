package installstats

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"niubwaf/internal/background"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultReportURL is the public collector for installations without an override.
const DefaultReportURL = "https://stats.niubwaf.com" + ReportPath

// ReleaseReportURLPrefix distinguishes the link-time value from the default URL
// present in all binaries. It is stripped before the URL is used.
const ReleaseReportURLPrefix = "niubwaf-official-installstats:"

const (
	identityName        = ".installstats-id"
	receiptName         = ".installstats-receipt"
	officialReceiptName = ".installstats-official-receipt"
	receiptValue        = "registered-v1\n"
)

// OfficialReportURL is set at link time for official distributions. It is
// public and carries no collector credential.
var OfficialReportURL string

type Reporter struct {
	dir      string
	endpoint string
	token    string
	receipt  string
	client   http.Client
}

func NewReporter(dir, endpoint, token string) (*Reporter, error) {
	receipt := receiptName
	officialURL := OfficialReportURL
	if officialURL == "" && endpoint == "" && token == "" {
		officialURL = DefaultReportURL
	}
	if officialURL != "" {
		endpoint, token = strings.TrimPrefix(officialURL, ReleaseReportURLPrefix), ""
		receipt = officialReceiptName
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		u.Path == "" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery {
		return nil, errors.New("装机统计地址必须为完整 HTTPS 地址，且不含认证信息、查询或片段")
	}
	if officialURL == "" && !validToken(token) {
		return nil, errors.New("装机统计令牌须为 32–512 个无空格的可打印 ASCII 字符")
	}
	return &Reporter{dir: dir, endpoint: u.String(), token: token, receipt: receipt, client: http.Client{
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

// Start reports only after service activation and exits once registration is
// acknowledged. Failed attempts use the same local identity for safe retries.
func (r *Reporter) Start(ctx context.Context) <-chan struct{} {
	if r == nil {
		return nil
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := background.Open(ctx, "install.report")
		defer t.Close()
		for ctx.Err() == nil {
			t.Begin()
			err := r.report(ctx)
			t.End(ctx, err)
			if err == nil {
				t.Complete()
				return
			} else if ctx.Err() == nil {
				log.Printf("装机统计上报未确认，将在后台重试: %v", err)
			}
			timer := time.NewTimer(15 * time.Minute)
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

func (r *Reporter) report(ctx context.Context) error {
	path := filepath.Join(r.dir, r.receipt)
	if saved, err := os.ReadFile(path); err == nil && string(saved) == receiptValue {
		return nil
	}
	identity, err := installationIdentity(filepath.Join(r.dir, identityName))
	if err != nil {
		return err
	}
	// Neither the raw local identity nor any installation attributes are sent.
	payload := sha256.Sum256(append(identity, "niubwaf:installation-count:v1"...))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.endpoint, bytes.NewReader(payload[:]))
	if err != nil {
		return errors.New("无法构造装机统计请求")
	}
	if r.token != "" {
		req.Header.Set("Authorization", "Bearer "+r.token)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "")
	response, err := r.client.Do(req)
	if err != nil {
		return errors.New("无法连接装机统计接收端")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		return fmt.Errorf("装机统计接收端返回 HTTP %d", response.StatusCode)
	}
	return replaceFile(path, []byte(receiptValue))
}

func installationIdentity(path string) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		data, err := readInstallationIdentity(path)
		if attempt == 5 || !isPublicationBusy(err) {
			return data, err
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func readInstallationIdentity(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		var generated [credentialBytes]byte
		rand.Read(generated[:])
		// Publish without replacement, so overlapping hot-upgrade workers
		// cannot overwrite one another's identity.
		if err := createFile(path, generated[:]); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
		data, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, err
	}
	if len(data) != credentialBytes {
		return nil, errors.New("本地装机统计凭据格式无效")
	}
	if err := syncParent(path); err != nil {
		return nil, err
	}
	return data, nil
}
