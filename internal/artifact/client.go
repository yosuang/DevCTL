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
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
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

	defaultMaxRetries     = 5
	defaultMaxAttempts    = 16
	defaultInitialBackoff = 250 * time.Millisecond
	defaultMaxBackoff     = 5 * time.Second
	stalePartMaxAge       = 7 * 24 * time.Hour

	// TypeApp marks an executable tool artifact.
	TypeApp = "app"
	// TypeData marks a platform-independent data/config artifact.
	TypeData = "data"
)

var (
	segmentRe          = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sha256Re           = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
	stalePartRe        = regexp.MustCompile(`^[0-9a-f]{64}\.part$`)
	contentRangeRe     = regexp.MustCompile(`^bytes (\d+)-(\d+)/(\d+)$`)
	unsatisfiableRange = regexp.MustCompile(`^bytes \*/(\d+)$`)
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
	Type   string `json:"type,omitempty"`
}

// Detail represents GET /artifacts/<name>?format=json.
type Detail struct {
	Name     string    `json:"name"`
	Source   string    `json:"source"`
	Type     string    `json:"type,omitempty"`
	Latest   string    `json:"latest"`
	Versions []Version `json:"versions"`
}

// ArtifactType returns the normalized artifact type, defaulting to TypeApp when omitted.
func (d *Detail) ArtifactType() string {
	if d == nil {
		return TypeApp
	}
	t := strings.ToLower(strings.TrimSpace(d.Type))
	if t == "" {
		return TypeApp
	}
	return t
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

// DownloadOptions configures resumable artifact download and verification.
type DownloadOptions struct {
	ExpectedSHA256 string
	ExpectedSize   int64
	ExpectedETag   string
	// ResumePath optionally sets a persistent .part file path for cross-process resume.
	// When empty, a private temporary file beside destPath is used and removed on failure.
	ResumePath     string
	MaxRetries     int
	MaxAttempts    int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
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
		var transport http.RoundTripper
		if base, ok := http.DefaultTransport.(*http.Transport); ok {
			cloned := base.Clone()
			cloned.ResponseHeaderTimeout = 30 * time.Second
			transport = cloned
		}
		httpClient = &http.Client{
			Transport: transport,
			Timeout:   2 * time.Minute,
		}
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

// ResumePartPath returns the persistent .part cache file path for sha256Hex inside cacheDir.
func ResumePartPath(cacheDir, sha256Hex string) (string, error) {
	if strings.TrimSpace(cacheDir) == "" {
		return "", errors.New("cache directory is required")
	}
	norm := strings.ToLower(strings.TrimSpace(sha256Hex))
	if !IsValidSHA256(norm) {
		return "", errors.New("sha256 must be 64 hex characters")
	}
	return filepath.Join(cacheDir, norm+".part"), nil
}

// DownloadToFile streams downloadPath from the coordinator into destPath
// and strictly verifies the computed SHA-256 against expectedSHA256.
func (c *Client) DownloadToFile(ctx context.Context, downloadPath, destPath, expectedSHA256 string) (string, int64, error) {
	return c.DownloadFile(ctx, downloadPath, destPath, DownloadOptions{
		ExpectedSHA256: expectedSHA256,
	})
}

// DownloadFile downloads downloadPath into destPath using HTTP Range 206 resume,
// exponential backoff retries, size checks, and strict SHA-256 verification.
func (c *Client) DownloadFile(ctx context.Context, downloadPath, destPath string, opts DownloadOptions) (string, int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateDownloadPath(downloadPath); err != nil {
		return "", 0, err
	}
	wantHex := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if !IsValidSHA256(wantHex) {
		return "", 0, errors.New("expected sha256 must be 64 hex characters")
	}
	if opts.ExpectedSize < 0 || opts.ExpectedSize > MaxDownloadBytes {
		return "", 0, fmt.Errorf("invalid expected size %d", opts.ExpectedSize)
	}
	opts = normalizeDownloadOptions(opts)

	destDir := filepath.Dir(destPath)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return "", 0, err
	}

	part, err := openPartialFile(destDir, opts.ResumePath)
	if err != nil {
		return "", 0, err
	}
	removePartOnExit := !part.persistent
	defer func() {
		part.closeAndCleanup(removePartOnExit)
	}()

	offset, preVerified, err := part.inspectExisting(opts.ExpectedSize, wantHex)
	if err != nil {
		removePartOnExit = true
		return "", 0, err
	}
	if preVerified {
		if err := finalizePartial(part, destPath); err != nil {
			removePartOnExit = true
			return "", 0, err
		}
		removePartOnExit = false
		return wantHex, offset, nil
	}

	dl := &resumableDownload{
		client:                  c,
		ctx:                     ctx,
		downloadPath:            downloadPath,
		wantHex:                 wantHex,
		opts:                    opts,
		part:                    part,
		offset:                  offset,
		expectedTotal:           opts.ExpectedSize,
		expectedETag:            normalizeETag(opts.ExpectedETag),
		startedFromExistingPart: part.persistent && offset > 0,
	}

	actualHex, totalBytes, hardFail, err := dl.run()
	if err != nil {
		if hardFail || !part.persistent || dl.offset == 0 {
			removePartOnExit = true
		}
		return "", 0, err
	}

	if err := finalizePartial(part, destPath); err != nil {
		removePartOnExit = true
		return "", 0, err
	}
	removePartOnExit = false
	return actualHex, totalBytes, nil
}

func normalizeDownloadOptions(opts DownloadOptions) DownloadOptions {
	if opts.MaxRetries <= 0 {
		opts.MaxRetries = defaultMaxRetries
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = defaultMaxAttempts
	}
	if opts.InitialBackoff <= 0 {
		opts.InitialBackoff = defaultInitialBackoff
	}
	if opts.MaxBackoff <= 0 {
		opts.MaxBackoff = defaultMaxBackoff
	}
	if opts.MaxBackoff < opts.InitialBackoff {
		opts.MaxBackoff = opts.InitialBackoff
	}
	return opts
}

type partialHandle struct {
	file       *os.File
	path       string
	persistent bool
	locked     bool
}

func openPartialFile(destDir, resumePath string) (*partialHandle, error) {
	if resumePath != "" {
		resDir := filepath.Dir(resumePath)
		if err := os.MkdirAll(resDir, 0o755); err != nil {
			return nil, err
		}
		cleanStaleParts(resDir, filepath.Base(resumePath), stalePartMaxAge)

		if info, lerr := os.Lstat(resumePath); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlink resume path %q", resumePath)
		}
		f, err := os.OpenFile(resumePath, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			return nil, err
		}
		locked, lockErr := tryLockFile(f)
		if lockErr == nil && locked {
			return &partialHandle{
				file:       f,
				path:       resumePath,
				persistent: true,
				locked:     true,
			}, nil
		}
		// Another process holds the lock (or locking is unavailable); fall back to an isolated temp file.
		_ = f.Close()
	}

	tmp, err := os.CreateTemp(destDir, ".artifact-*.part")
	if err != nil {
		return nil, err
	}
	if err := tmp.Chmod(0o600); err != nil {
		tmpPath := tmp.Name()
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return nil, err
	}
	return &partialHandle{
		file:       tmp,
		path:       tmp.Name(),
		persistent: false,
	}, nil
}

func (p *partialHandle) closeAndCleanup(remove bool) {
	if p.file != nil {
		if p.locked {
			unlockFile(p.file)
			p.locked = false
		}
		_ = p.file.Close()
		p.file = nil
	}
	if remove && p.path != "" {
		_ = os.Remove(p.path)
	}
}

func (p *partialHandle) reset() error {
	if err := p.file.Truncate(0); err != nil {
		return err
	}
	_, err := p.file.Seek(0, io.SeekStart)
	return err
}

func (p *partialHandle) inspectExisting(expectedSize int64, wantHex string) (int64, bool, error) {
	info, err := p.file.Stat()
	if err != nil {
		return 0, false, err
	}
	size := info.Size()
	if size == 0 {
		return 0, false, nil
	}
	if size > MaxDownloadBytes || (expectedSize > 0 && size > expectedSize) {
		if err := p.reset(); err != nil {
			return 0, false, err
		}
		return 0, false, nil
	}
	if expectedSize > 0 && size == expectedSize {
		actual, err := hashOpenedFile(p.file)
		if err == nil && subtle.ConstantTimeCompare([]byte(actual), []byte(wantHex)) == 1 {
			return size, true, nil
		}
		if err := p.reset(); err != nil {
			return 0, false, err
		}
		return 0, false, nil
	}
	if _, err := p.file.Seek(size, io.SeekStart); err != nil {
		return 0, false, err
	}
	return size, false, nil
}

func finalizePartial(part *partialHandle, destPath string) error {
	if err := part.file.Sync(); err != nil {
		return err
	}
	if part.locked {
		unlockFile(part.file)
		part.locked = false
	}
	if err := part.file.Close(); err != nil {
		part.file = nil
		return err
	}
	part.file = nil

	if err := os.Rename(part.path, destPath); err == nil {
		part.path = ""
		return nil
	}
	if err := AtomicInstallFile(part.path, destPath, 0o600); err != nil {
		return err
	}
	_ = os.Remove(part.path)
	part.path = ""
	return nil
}

func cleanStaleParts(dir, keepBase string, maxAge time.Duration) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	now := time.Now()
	for _, entry := range entries {
		name := entry.Name()
		if name == keepBase || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		if !stalePartRe.MatchString(name) {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if now.Sub(info.ModTime()) > maxAge {
			_ = os.Remove(filepath.Join(dir, name))
		}
	}
}

type resumableDownload struct {
	client                  *Client
	ctx                     context.Context
	downloadPath            string
	wantHex                 string
	opts                    DownloadOptions
	part                    *partialHandle
	offset                  int64
	expectedTotal           int64
	expectedETag            string
	startedFromExistingPart bool
	retriedClean            bool
	attempts                int
	consecutiveFailures     int
}

func (d *resumableDownload) run() (string, int64, bool, error) {
	for {
		done, hardFail, err := d.step()
		if err != nil {
			return "", 0, hardFail, err
		}
		if !done {
			continue
		}

		if d.offset > MaxDownloadBytes {
			return "", 0, true, fmt.Errorf("artifact %s exceeds %d byte limit", d.downloadPath, MaxDownloadBytes)
		}
		if d.opts.ExpectedSize > 0 && d.offset != d.opts.ExpectedSize {
			return "", 0, true, fmt.Errorf("size mismatch: got %d bytes, want %d", d.offset, d.opts.ExpectedSize)
		}
		if d.expectedTotal > 0 && d.offset != d.expectedTotal {
			return "", 0, true, fmt.Errorf("size mismatch: got %d bytes, expected %d", d.offset, d.expectedTotal)
		}

		actual, err := hashOpenedFile(d.part.file)
		if err != nil {
			return "", 0, true, err
		}
		if subtle.ConstantTimeCompare([]byte(actual), []byte(d.wantHex)) == 1 {
			return actual, d.offset, false, nil
		}

		// If we resumed from an existing pre-populated .part file, retry once from byte 0
		// in case local cached bytes were stale or corrupted.
		if d.startedFromExistingPart && !d.retriedClean && d.attempts < d.opts.MaxAttempts {
			if err := d.resetTransfer(); err != nil {
				return "", 0, true, err
			}
			d.startedFromExistingPart = false
			d.retriedClean = true
			d.consecutiveFailures = 0
			continue
		}

		return "", 0, true, fmt.Errorf("sha256 mismatch: got %s, want %s", actual, d.wantHex)
	}
}

func (d *resumableDownload) step() (done bool, hardFail bool, err error) {
	if err := d.ctx.Err(); err != nil {
		_ = d.part.file.Sync()
		return false, false, err
	}
	if d.attempts >= d.opts.MaxAttempts {
		return false, false, fmt.Errorf("download %s exceeded %d attempts", d.downloadPath, d.opts.MaxAttempts)
	}
	d.attempts++

	resp, err := d.doRequest()
	if err != nil {
		if d.ctx.Err() != nil {
			_ = d.part.file.Sync()
			return false, false, d.ctx.Err()
		}
		return false, false, d.handleRetryable(0, err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusOK:
		return d.handleOK(resp)
	case http.StatusPartialContent:
		return d.handlePartial(resp)
	case http.StatusRequestedRangeNotSatisfiable:
		return d.handleRangeNotSatisfiable(resp)
	case http.StatusRequestTimeout, http.StatusTooManyRequests,
		http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"), d.opts.MaxBackoff)
		return false, false, d.handleRetryable(retryAfter, fmt.Errorf("download %s failed with status %d", d.downloadPath, resp.StatusCode))
	default:
		return false, false, fmt.Errorf("download %s failed with status %d", d.downloadPath, resp.StatusCode)
	}
}

func (d *resumableDownload) doRequest() (*http.Response, error) {
	req, err := http.NewRequestWithContext(d.ctx, http.MethodGet, d.client.origin+d.downloadPath, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "devctl")
	if d.offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", d.offset))
	}
	return d.client.http.Do(req)
}

func (d *resumableDownload) handleOK(resp *http.Response) (bool, bool, error) {
	if resp.ContentLength > MaxDownloadBytes {
		return false, true, fmt.Errorf("artifact %s exceeds %d byte limit", d.downloadPath, MaxDownloadBytes)
	}
	if d.opts.ExpectedSize > 0 && resp.ContentLength >= 0 && resp.ContentLength != d.opts.ExpectedSize {
		return false, true, fmt.Errorf("content-length %d does not match expected size %d", resp.ContentLength, d.opts.ExpectedSize)
	}

	// Safety: server ignored Range (or does not support 206); never append 200 body at offset > 0.
	if d.offset > 0 {
		if err := d.part.reset(); err != nil {
			return false, true, err
		}
		d.offset = 0
		d.startedFromExistingPart = false
	} else if _, err := d.part.file.Seek(0, io.SeekStart); err != nil {
		return false, true, err
	}

	if d.expectedTotal == 0 && resp.ContentLength > 0 {
		d.expectedTotal = resp.ContentLength
	}
	if respETag := normalizeETag(resp.Header.Get("ETag")); respETag != "" {
		d.expectedETag = respETag
	}

	limit := MaxDownloadBytes + 1
	if d.expectedTotal > 0 && d.expectedTotal+1 < limit {
		limit = d.expectedTotal + 1
	}

	n, copyErr := io.Copy(d.part.file, io.LimitReader(resp.Body, limit))
	d.offset += n

	if d.offset > MaxDownloadBytes {
		return false, true, fmt.Errorf("artifact %s exceeds %d byte limit", d.downloadPath, MaxDownloadBytes)
	}
	if d.expectedTotal > 0 && d.offset > d.expectedTotal {
		return false, true, fmt.Errorf("artifact %s exceeded expected size %d", d.downloadPath, d.expectedTotal)
	}

	if copyErr != nil {
		if d.ctx.Err() != nil {
			_ = d.part.file.Sync()
			return false, false, d.ctx.Err()
		}
		return false, false, d.onInterruptedStream(n, copyErr)
	}

	if (resp.ContentLength >= 0 && n < resp.ContentLength) || (d.expectedTotal > 0 && d.offset < d.expectedTotal) {
		return false, false, d.onInterruptedStream(n, io.ErrUnexpectedEOF)
	}
	return true, false, nil
}

func (d *resumableDownload) handlePartial(resp *http.Response) (bool, bool, error) {
	start, end, total, ok := parseContentRange(resp.Header.Get("Content-Range"))
	if !ok {
		return false, true, fmt.Errorf("invalid Content-Range header %q", resp.Header.Get("Content-Range"))
	}
	if start != d.offset {
		return false, true, fmt.Errorf("unexpected Content-Range start %d, want %d", start, d.offset)
	}
	if total > MaxDownloadBytes {
		return false, true, fmt.Errorf("artifact %s exceeds %d byte limit", d.downloadPath, MaxDownloadBytes)
	}
	if d.opts.ExpectedSize > 0 && total != d.opts.ExpectedSize {
		return false, true, fmt.Errorf("content-range total %d does not match expected size %d", total, d.opts.ExpectedSize)
	}
	if d.expectedTotal > 0 && total != d.expectedTotal {
		if err := d.resetTransfer(); err != nil {
			return false, true, err
		}
		return false, false, d.handleRetryable(0, fmt.Errorf("remote size changed from %d to %d", d.expectedTotal, total))
	}
	if d.expectedTotal == 0 {
		d.expectedTotal = total
	}

	if respETag := normalizeETag(resp.Header.Get("ETag")); respETag != "" {
		if d.expectedETag != "" && respETag != d.expectedETag {
			if err := d.resetTransfer(); err != nil {
				return false, true, err
			}
			return false, false, d.handleRetryable(0, errors.New("remote etag changed mid-download"))
		}
		if d.expectedETag == "" {
			d.expectedETag = respETag
		}
	}

	chunkLen := end - start + 1
	if resp.ContentLength >= 0 && resp.ContentLength != chunkLen {
		return false, true, fmt.Errorf("content-length %d mismatches range span %d", resp.ContentLength, chunkLen)
	}

	if _, err := d.part.file.Seek(d.offset, io.SeekStart); err != nil {
		return false, true, err
	}
	n, copyErr := io.Copy(d.part.file, io.LimitReader(resp.Body, chunkLen+1))
	d.offset += n

	if n > chunkLen || d.offset > d.expectedTotal {
		return false, true, fmt.Errorf("artifact %s exceeded expected range size", d.downloadPath)
	}

	if copyErr != nil {
		if d.ctx.Err() != nil {
			_ = d.part.file.Sync()
			return false, false, d.ctx.Err()
		}
		return false, false, d.onInterruptedStream(n, copyErr)
	}

	if d.offset == d.expectedTotal {
		return true, false, nil
	}
	if err := d.part.file.Sync(); err != nil {
		return false, true, err
	}
	if n > 0 {
		d.consecutiveFailures = 0
		return false, false, nil
	}
	return false, false, d.handleRetryable(0, io.ErrUnexpectedEOF)
}

func (d *resumableDownload) handleRangeNotSatisfiable(resp *http.Response) (bool, bool, error) {
	if total, ok := parseUnsatisfiableTotal(resp.Header.Get("Content-Range")); ok {
		if d.offset > 0 && total == d.offset && (d.opts.ExpectedSize == 0 || total == d.opts.ExpectedSize) {
			d.expectedTotal = total
			return true, false, nil
		}
	}
	if err := d.resetTransfer(); err != nil {
		return false, true, err
	}
	return false, false, d.handleRetryable(0, fmt.Errorf("download %s returned 416 range not satisfiable", d.downloadPath))
}

func (d *resumableDownload) resetTransfer() error {
	if err := d.part.reset(); err != nil {
		return err
	}
	d.offset = 0
	d.expectedTotal = d.opts.ExpectedSize
	d.expectedETag = normalizeETag(d.opts.ExpectedETag)
	return nil
}

func (d *resumableDownload) onInterruptedStream(bytesRead int64, cause error) error {
	if err := d.part.file.Sync(); err != nil {
		return err
	}
	if bytesRead > 0 {
		// Forward progress was made; reset consecutive failure count and resume promptly.
		d.consecutiveFailures = 0
		return nil
	}
	return d.handleRetryable(0, cause)
}

func (d *resumableDownload) handleRetryable(retryAfter time.Duration, cause error) error {
	d.consecutiveFailures++
	if d.consecutiveFailures > d.opts.MaxRetries || d.attempts >= d.opts.MaxAttempts {
		return cause
	}
	delay := retryAfter
	if delay <= 0 {
		delay = computeBackoff(d.opts.InitialBackoff, d.opts.MaxBackoff, d.consecutiveFailures-1)
	}
	return sleepContext(d.ctx, delay)
}

func computeBackoff(initial, maxDelay time.Duration, attempt int) time.Duration {
	delay := initial
	for range attempt {
		if delay >= maxDelay/2 {
			delay = maxDelay
			break
		}
		delay *= 2
	}
	if delay > maxDelay {
		delay = maxDelay
	}
	// Apply +/-25% jitter while staying within [initial/2, maxDelay].
	jitterSpan := delay / 2
	if jitterSpan <= 0 {
		return delay
	}
	jittered := delay - jitterSpan/2 + rand.N(jitterSpan)
	if jittered > maxDelay {
		return maxDelay
	}
	if jittered < 0 {
		return 0
	}
	return jittered
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func parseContentRange(header string) (start, end, total int64, ok bool) {
	m := contentRangeRe.FindStringSubmatch(strings.TrimSpace(header))
	if m == nil {
		return 0, 0, 0, false
	}
	start, err1 := strconv.ParseInt(m[1], 10, 64)
	end, err2 := strconv.ParseInt(m[2], 10, 64)
	total, err3 := strconv.ParseInt(m[3], 10, 64)
	if err1 != nil || err2 != nil || err3 != nil {
		return 0, 0, 0, false
	}
	if start < 0 || end < start || total <= end {
		return 0, 0, 0, false
	}
	return start, end, total, true
}

func parseUnsatisfiableTotal(header string) (int64, bool) {
	m := unsatisfiableRange.FindStringSubmatch(strings.TrimSpace(header))
	if m == nil {
		return 0, false
	}
	total, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil || total < 0 {
		return 0, false
	}
	return total, true
}

func parseRetryAfter(header string, maxDelay time.Duration) time.Duration {
	trimmed := strings.TrimSpace(header)
	if trimmed == "" {
		return 0
	}
	secs, err := strconv.Atoi(trimmed)
	if err != nil || secs <= 0 {
		return 0
	}
	d := time.Duration(secs) * time.Second
	if d > maxDelay {
		return maxDelay
	}
	return d
}

func normalizeETag(etag string) string {
	trimmed := strings.TrimSpace(etag)
	if strings.HasPrefix(trimmed, "W/") {
		return strings.TrimSpace(trimmed[2:])
	}
	return trimmed
}

func hashOpenedFile(f *os.File) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	hasher := sha256.New()
	if _, err := io.Copy(hasher, io.LimitReader(f, MaxDownloadBytes+1)); err != nil {
		return "", err
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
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
