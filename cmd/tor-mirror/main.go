package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"niubwaf/internal/torfeed"
)

const (
	giteeFile   = "https://gitee.com/api/v5/repos/dklwj/NiuBWAF/contents/internal/proxy/data/tor_exits.txt"
	giteeBranch = "main"
	maxResponse = 512 << 10
)

var blobRevision = regexp.MustCompile(`^[0-9a-f]{40}$`)

func main() {
	check := flag.Bool("check", false, "compare with Gitee without publishing")
	flag.Parse()
	token := strings.TrimSpace(os.Getenv("GITEE_TOR_MIRROR_TOKEN"))
	if !*check && token == "" {
		log.Fatal("GITEE_TOR_MIRROR_TOKEN is required to publish")
	}
	client := &http.Client{
		Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	message, err := syncMirror(context.Background(), client, torfeed.OfficialURL, giteeFile, giteeBranch, token, *check)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println(message)
}

func syncMirror(ctx context.Context, client *http.Client, official, target, branch, token string, check bool) (string, error) {
	upstream, err := request(ctx, client, http.MethodGet, official, nil)
	if err != nil {
		return "", fmt.Errorf("fetch Tor Project: %w", err)
	}
	incoming, err := torfeed.Parse(string(upstream))
	if err != nil {
		return "", fmt.Errorf("validate Tor Project: %w", err)
	}
	data, err := request(ctx, client, http.MethodGet, target+"?"+url.Values{"ref": {branch}}.Encode(), nil)
	if err != nil {
		return "", fmt.Errorf("read current Gitee file: %w", err)
	}
	var current struct {
		SHA, Encoding, Content, Type string
	}
	if err := json.Unmarshal(data, &current); err != nil || !blobRevision.MatchString(current.SHA) ||
		current.Encoding != "base64" || current.Type != "file" {
		return "", fmt.Errorf("invalid Gitee file metadata")
	}
	previousBody, err := base64.StdEncoding.DecodeString(current.Content)
	if err != nil {
		return "", fmt.Errorf("invalid Gitee file encoding")
	}
	previous, err := torfeed.Parse(string(previousBody))
	if err != nil {
		return "", fmt.Errorf("invalid existing Gitee list: %w", err)
	}
	if len(incoming) < 100 || len(incoming)*2 < len(previous) {
		return "", fmt.Errorf("refusing unusually small list: %d entries, current Gitee file has %d", len(incoming), len(previous))
	}
	if maps.Equal(incoming, previous) && !torfeed.SnapshotTime(string(previousBody)).IsZero() {
		return fmt.Sprintf("Gitee mirror is current (%d entries)", len(incoming)), nil
	}
	if check {
		return fmt.Sprintf("Validated %d official entries and %d mirrored entries; update available", len(incoming), len(previous)), nil
	}
	content := torfeed.SnapshotHeader + time.Now().UTC().Format(time.RFC3339) + "\n" +
		strings.Join(slices.Sorted(maps.Keys(incoming)), "\n") + "\n"
	body, err := json.Marshal(map[string]string{
		"access_token": token,
		"branch":       branch,
		"sha":          current.SHA,
		"message":      "Sync Tor exit list from Tor Project",
		"content":      base64.StdEncoding.EncodeToString([]byte(content)),
	})
	if err != nil {
		return "", err
	}
	if _, err = request(ctx, client, http.MethodPut, target, bytes.NewReader(body)); err != nil {
		return "", fmt.Errorf("write Gitee mirror: %w", err)
	}
	return fmt.Sprintf("Updated Gitee mirror (%d entries)", len(incoming)), nil
}

func request(ctx context.Context, client *http.Client, method, address string, body io.Reader) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, body)
	if err != nil {
		return nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	response, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if len(data) > maxResponse {
		return nil, fmt.Errorf("response exceeds size limit")
	}
	return data, err
}
