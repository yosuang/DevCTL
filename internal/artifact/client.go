// Package artifact provides a read-only HTTP client and safe archive helpers
// for the DevCTL R2 Artifact Gateway (Option B manifest contract).
package artifact

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	maxMetadataBytes = 2 << 20
	// MaxDownloadBytes caps a single artifact download at 256 MiB.
	MaxDownloadBytes int64 = 256 << 20
)

var (
	segmentRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// Index represents GET /artifacts?format=json.
type Index struct {
	Source string      `json:"source"`
	Items  []IndexItem `json:"items"`
}

// IndexItem represents one artifact entry in Index.
type IndexItem struct {
	Name   string `json:"name"`
	Href   string `json:"href"`
	Latest string `json:"latest,omitempty"`
}

// Detail represents GET /artifacts/<name>?format=json.
type Detail struct {
	Name     string    `json:"name"`
	Source   string    `json:"source"`
	Latest   string    `json:"latest"`
	Versions []Version `json:"versions"`
}

// Version represents a single release version of an artifact.
type Version struct {
	Version     string `json:"version"`
	UpstreamURL string `json:"upstream_url,omitempty"`
	Files       []File `json:"files"`
}

// File represents one downloadable file inside a Version.
type File struct {
	Name        string `json:"name"`
	Size        int64  `json:"size"`
	DownloadURL string `json:"download_url"`
	SHA256      string `json:"sha256"`
	OS          string `json:"os,omitempty"`
	Arch        string `json:"arch,omitempty"`
	ETag        string `json:"etag,omitempty"`
	Uploaded    string `json:"uploaded,omitempty"`
}

// Client queries and downloads artifacts from a coordinator origin.
type Client struct {
	origin string
	http   *http.Client
}

// ParseOrigin validates and normalizes a coordinator origin URL.
// HTTP is permitted only for loopback hosts (localhost, 127.0.0.1, ::1).
func ParseOrigin(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("coordinator URL is empty")
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" || parsed.Opaque != "" || parsed.User != nil {
		return "", errors.New("coordinator URL is invalid")
	}
	if parsed.Scheme != "https" && parsed.Scheme != "http" {
		return "", errors.New("coordinator URL must use https or loopback http")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") {
		return "", errors.New("coordinator URL must be an origin without path or query")
	}
	host := strings.ToLower(parsed.Hostname())
	if host == "" || strings.Contains(host, "%") {
		return "", errors.New("coordinator hostname is invalid")
	}
	if parsed.Scheme == "http" && host != "localhost" && host != "127.0.0.1" && host != "::1" {
		return "", errors.New("http coordinator is allowed only on loopback")
	}
	if port := parsed.Port(); port != "" {
		n, convErr := strconv.Atoi(port)
		if convErr != nil || n < 1 || n > 65535 {
			return "", errors.New("coordinator port is invalid")
		}
		if (parsed.Scheme == "https" && port == "443") || (parsed.Scheme == "http" && port == "80") {
			return (&url.URL{Scheme: parsed.Scheme, Host: formatHost(host)}).String(), nil
		}
		return (&url.URL{Scheme: parsed.Scheme, Host: net.JoinHostPort(host, port)}).String(), nil
	}
	return (&url.URL{Scheme: parsed.Scheme, Host: formatHost(host)}).String(), nil
}

func formatHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

// NewClient creates an Artifact Gateway client for origin.
func NewClient(origin string, httpClient *http.Client) (*Client, error) {
	norm, err := ParseOrigin(origin)
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Minute}
	}
	return &Client{origin: norm, http: httpClient}, nil
}

// Origin returns the normalized coordinator origin.
func (c *Client) Origin() string {
	return c.origin
}

// List fetches GET /artifacts?format=json and requires a manifest response.
func (c *Client) List(ctx context.Context) (*Index, error) {
	var out Index
	if err := c.getJSON(ctx, "/artifacts?format=json", &out); err != nil {
		return nil, err
	}
	if out.Source != "manifest" {
		return nil, fmt.Errorf("artifact gateway source is %q, want \"manifest\"", out.Source)
	}
	return &out, nil
}

// Detail fetches GET /artifacts/<name>?format=json and requires a manifest response.
func (c *Client) Detail(ctx context.Context, name string) (*Detail, error) {
	if !segmentRe.MatchString(name) || strings.Contains(name, "..") {
		return nil, fmt.Errorf("invalid artifact name %q", name)
	}
	var out Detail
	if err := c.getJSON(ctx, "/artifacts/"+name+"?format=json", &out); err != nil {
		return nil, err
	}
	if out.Source != "manifest" {
		return nil, fmt.Errorf("artifact %q source is %q, want \"manifest\"", name, out.Source)
	}
	return &out, nil
}

// SelectVersion picks the requested version or detail.Latest.
func SelectVersion(detail *Detail, want string) (*Version, error) {
	if detail == nil || len(detail.Versions) == 0 {
		return nil, errors.New("no versions available")
	}
	target := strings.TrimSpace(want)
	if target == "" {
		if detail.Latest == "" {
			return nil, errors.New("manifest missing latest version")
		}
		target = detail.Latest
	}
	targetNoV := strings.TrimPrefix(target, "v")
	for i := range detail.Versions {
		ver := &detail.Versions[i]
		if ver.Version == target || strings.TrimPrefix(ver.Version, "v") == targetNoV {
			return ver, nil
		}
	}
	return nil, fmt.Errorf("version %q not found", target)
}

// MatchFile selects the file matching goos and goarch via manifest metadata.
func MatchFile(files []File, goos, goarch string) (*File, error) {
	if goos == "" {
		goos = runtime.GOOS
	}
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	for i := range files {
		f := &files[i]
		if strings.EqualFold(f.OS, goos) && strings.EqualFold(f.Arch, goarch) {
			return f, nil
		}
	}
	return nil, fmt.Errorf("no artifact file found for %s/%s", goos, goarch)
}

// IsValidSHA256 reports whether s is a 64-character hexadecimal SHA-256 digest.
func IsValidSHA256(s string) bool {
	return sha256Re.MatchString(strings.TrimSpace(s))
}

// DownloadToFile streams downloadPath from the coordinator into destPath
// and strictly verifies the computed SHA-256 against expectedSHA256.
func (c *Client) DownloadToFile(ctx context.Context, downloadPath, destPath, expectedSHA256 string) (string, int64, error) {
	if err := validateDownloadPath(downloadPath); err != nil {
		return "", 0, err
	}
	wantHex := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if !IsValidSHA256(wantHex) {
		return "", 0, errors.New("expected sha256 must be 64 hex characters")
	}

	resp, err := c.doGet(ctx, downloadPath, "")
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", 0, fmt.Errorf("download %s failed with status %d", downloadPath, resp.StatusCode)
	}

	out, err := os.OpenFile(destPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return "", 0, err
	}

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, MaxDownloadBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(out, hasher), limited)
	closeErr := out.Close()

	if copyErr != nil || closeErr != nil {
		_ = os.Remove(destPath)
		if copyErr != nil {
			return "", 0, copyErr
		}
		return "", 0, closeErr
	}
	if written > MaxDownloadBytes {
		_ = os.Remove(destPath)
		return "", 0, fmt.Errorf("artifact %s exceeds %d byte limit", downloadPath, MaxDownloadBytes)
	}

	actual := hex.EncodeToString(hasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actual), []byte(wantHex)) != 1 {
		_ = os.Remove(destPath)
		return "", 0, fmt.Errorf("sha256 mismatch: got %s, want %s", actual, wantHex)
	}
	return actual, written, nil
}

func (c *Client) getJSON(ctx context.Context, path string, dst any) error {
	resp, err := c.doGet(ctx, path, "application/json")
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxMetadataBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxMetadataBytes {
		return errors.New("coordinator metadata response too large")
	}
	if resp.StatusCode != http.StatusOK {
		var apiErr struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(body, &apiErr) == nil && apiErr.Error != "" {
			return fmt.Errorf("coordinator returned %d: %s", resp.StatusCode, apiErr.Error)
		}
		return fmt.Errorf("coordinator returned status %d", resp.StatusCode)
	}
	if err := json.Unmarshal(body, dst); err != nil {
		return fmt.Errorf("decode coordinator response: %w", err)
	}
	return nil
}

func (c *Client) doGet(ctx context.Context, relPath, accept string) (*http.Response, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.origin+relPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "devctl")
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	return c.http.Do(req)
}

func validateDownloadPath(p string) error {
	if !strings.HasPrefix(p, "/artifacts/") {
		return fmt.Errorf("invalid download path %q", p)
	}
	if strings.ContainsAny(p, "%\\?#\r\n") || strings.Contains(p, "..") {
		return fmt.Errorf("unsafe download path %q", p)
	}
	return nil
}
