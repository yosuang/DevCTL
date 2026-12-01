package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseOrigin(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"https://devctl.yosuang.dev/", "https://devctl.yosuang.dev"},
		{"https://Example.COM:443", "https://example.com"},
		{"https://example.com:8443/", "https://example.com:8443"},
		{"http://127.0.0.1:8787", "http://127.0.0.1:8787"},
		{"http://localhost:80/", "http://localhost"},
		{"http://[::1]:8787", "http://[::1]:8787"},
	}
	for _, tc := range valid {
		got, err := ParseOrigin(tc.in)
		if err != nil || got != tc.want {
			t.Fatalf("ParseOrigin(%q) = (%q, %v), want %q", tc.in, got, err, tc.want)
		}
	}

	invalid := []string{
		"",
		"ftp://example.com",
		"http://example.com",
		"https://user@example.com",
		"https://example.com/path",
		"https://example.com?a=1",
		"https://example.com#frag",
	}
	for _, raw := range invalid {
		if got, err := ParseOrigin(raw); err == nil {
			t.Fatalf("ParseOrigin(%q) = %q, expected error", raw, got)
		}
	}
}

func TestClientManifestOnlyAndDownload(t *testing.T) {
	payload := []byte("hello-artifact-binary")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/artifacts":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"source":"manifest","items":[{"name":"pi","href":"/artifacts/pi","latest":"v1.7.0","type":"app"},{"name":"mihomo-cfg","href":"/artifacts/mihomo-cfg","latest":"v1","type":"data"}]}`))
		case "/artifacts/pi":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"name":"pi",
				"source":"manifest",
				"type":"app",
				"latest":"v1.7.0",
				"versions":[
					{"version":"v1.7.0","files":[
						{"name":"pi-darwin-arm64.tar.gz","size":21,"sha256":"` + hexSum + `","os":"darwin","arch":"arm64","download_url":"/artifacts/pi/v1.7.0/pi-darwin-arm64.tar.gz"}
					]}
				]
			}`))
		case "/artifacts/mihomo-cfg":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"name":"mihomo-cfg",
				"source":"manifest",
				"type":"data",
				"latest":"v1",
				"versions":[{"version":"v1","files":[{"name":"cn-domain.mrs","size":3,"sha256":"` + hexSum + `","download_url":"/artifacts/mihomo-cfg/v1/cn-domain.mrs"}]}]
			}`))
		case "/artifacts/legacy":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"name":"legacy","source":"list","latest":null,"versions":[]}`))
		case "/artifacts/pi/v1.7.0/pi-darwin-arm64.tar.gz":
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"not_found"}`))
		}
	}))
	t.Cleanup(srv.Close)

	client, err := NewClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	idx, err := client.List(context.Background())
	if err != nil || len(idx.Items) != 2 || idx.Items[0].Latest != "v1.7.0" || idx.Items[0].Type != TypeApp || idx.Items[1].Type != TypeData {
		t.Fatalf("List: %+v, %v", idx, err)
	}
	detail, err := client.Detail(context.Background(), "pi")
	if err != nil || detail.Latest != "v1.7.0" || detail.ArtifactType() != TypeApp {
		t.Fatalf("Detail: %+v, %v", detail, err)
	}
	dataDetail, err := client.Detail(context.Background(), "mihomo-cfg")
	if err != nil || dataDetail.ArtifactType() != TypeData {
		t.Fatalf("dataDetail: %+v, %v", dataDetail, err)
	}
	if (&Detail{}).ArtifactType() != TypeApp {
		t.Fatal("default ArtifactType should be app")
	}
	if _, err := client.Detail(context.Background(), "legacy"); err == nil {
		t.Fatal("expected non-manifest source to fail")
	}

	ver, err := SelectVersion(detail, "")
	if err != nil || ver.Version != "v1.7.0" {
		t.Fatalf("SelectVersion: %+v, %v", ver, err)
	}
	file, err := MatchFile(ver.Files, "darwin", "arm64")
	if err != nil || file.Name != "pi-darwin-arm64.tar.gz" {
		t.Fatalf("MatchFile: %+v, %v", file, err)
	}
	if _, err := MatchFile(ver.Files, "windows", "amd64"); err == nil {
		t.Fatal("expected missing platform error")
	}

	dest := filepath.Join(t.TempDir(), "pi.tar.gz")
	gotSum, n, err := client.DownloadToFile(context.Background(), file.DownloadURL, dest, file.SHA256)
	if err != nil || gotSum != hexSum || n != int64(len(payload)) {
		t.Fatalf("DownloadToFile = (%q, %d, %v)", gotSum, n, err)
	}

	badDest := filepath.Join(t.TempDir(), "bad.tar.gz")
	if _, _, err := client.DownloadToFile(context.Background(), file.DownloadURL, badDest, ""); err == nil {
		t.Fatal("expected empty sha256 to fail closed")
	}
	if _, _, err := client.DownloadToFile(context.Background(), file.DownloadURL, badDest, strings.Repeat("0", 64)); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}
	if _, err := os.Stat(badDest); !os.IsNotExist(err) {
		t.Fatal("mismatched file should be removed")
	}
	if _, _, err := client.DownloadToFile(context.Background(), "/artifacts/pi/../secret", badDest, hexSum); err == nil {
		t.Fatal("expected unsafe path error")
	}
}

func TestDownloadFileRangeResumeAndRetry(t *testing.T) {
	payload := bytes.Repeat([]byte("0123456789abcdef"), 64) // 1024 bytes
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var reqCount atomic.Int32
	var sawRange string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := reqCount.Add(1)
		switch n {
		case 1:
			// Simulate abrupt mid-stream disconnect after 300 bytes.
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("ETag", `"v1"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload[:300])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
		case 2:
			// Transient 503 with Retry-After should trigger backoff retry.
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusServiceUnavailable)
		case 3:
			sawRange = r.Header.Get("Range")
			if sawRange != "bytes=300-" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			// Return bounded chunk (300..699) to exercise multi-chunk 206 loop.
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 300-699/%d", len(payload)))
			w.Header().Set("Content-Length", "400")
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[300:700])
		case 4:
			if r.Header.Get("Range") != "bytes=700-" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("ETag", `"v1"`)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 700-%d/%d", len(payload)-1, len(payload)))
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)-700))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[700:])
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	t.Cleanup(srv.Close)

	client, err := NewClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	dest := filepath.Join(t.TempDir(), "resumed.bin")
	gotSum, n, err := client.DownloadFile(t.Context(), "/artifacts/devctl/v1.0.0/devctl.tar.gz", dest, DownloadOptions{
		ExpectedSHA256: hexSum,
		ExpectedSize:   int64(len(payload)),
		ExpectedETag:   `"v1"`,
		InitialBackoff: time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("DownloadFile failed: %v", err)
	}
	if gotSum != hexSum || n != int64(len(payload)) || sawRange != "bytes=300-" {
		t.Fatalf("got (%q, %d, range=%q), want (%q, %d)", gotSum, n, sawRange, hexSum, len(payload))
	}
	gotBytes, err := os.ReadFile(dest)
	if err != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded payload mismatch: err=%v len=%d", err, len(gotBytes))
	}
}

func TestDownloadFileCrossProcessOptionBResumeAndSelfHeal(t *testing.T) {
	payload := []byte(strings.Repeat("devctl-resume-", 40))
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	var secondCallFirstRange string
	var phase atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch phase.Load() {
		case 0:
			// First invocation receives 120 bytes then disconnects.
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.Header().Set("ETag", `"etag-a"`)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload[:120])
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			if hj, ok := w.(http.Hijacker); ok {
				if conn, _, err := hj.Hijack(); err == nil {
					_ = conn.Close()
				}
			}
		case 1:
			// Second invocation resumes from persisted .part file.
			secondCallFirstRange = r.Header.Get("Range")
			if secondCallFirstRange != "bytes=120-" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("ETag", `"etag-a"`)
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 120-%d/%d", len(payload)-1, len(payload)))
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)-120))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[120:])
		case 2:
			// Full 200 OK fallback for corrupted .part self-heal.
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}
	}))
	t.Cleanup(srv.Close)

	client, err := NewClient(srv.URL, srv.Client())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	cacheDir := filepath.Join(dir, "cache")
	resumePath, err := ResumePartPath(cacheDir, hexSum)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(dir, "out", "devctl.tar.gz")

	// Simulate first process failing after MaxAttempts: 1; .part must be preserved on disk.
	if _, _, err := client.DownloadFile(t.Context(), "/artifacts/devctl/v1.0.0/devctl.tar.gz", dest, DownloadOptions{
		ExpectedSHA256: hexSum,
		ExpectedSize:   int64(len(payload)),
		ExpectedETag:   `"etag-a"`,
		ResumePath:     resumePath,
		MaxAttempts:    1,
		InitialBackoff: time.Millisecond,
	}); err == nil {
		t.Fatal("expected first attempt to fail after truncation")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatal("dest should not exist before completion")
	}
	partInfo, err := os.Stat(resumePath)
	if err != nil || partInfo.Size() != 120 {
		t.Fatalf("expected persisted .part of 120 bytes, got info=%v err=%v", partInfo, err)
	}

	// Second invocation resumes seamlessly from 120 and removes .part upon completion.
	phase.Store(1)
	gotSum, n, err := client.DownloadFile(t.Context(), "/artifacts/devctl/v1.0.0/devctl.tar.gz", dest, DownloadOptions{
		ExpectedSHA256: hexSum,
		ExpectedSize:   int64(len(payload)),
		ExpectedETag:   `"etag-a"`,
		ResumePath:     resumePath,
		InitialBackoff: time.Millisecond,
	})
	if err != nil || gotSum != hexSum || n != int64(len(payload)) || secondCallFirstRange != "bytes=120-" {
		t.Fatalf("second DownloadFile = (%q, %d, range=%q, err=%v)", gotSum, n, secondCallFirstRange, err)
	}
	if _, err := os.Stat(resumePath); !os.IsNotExist(err) {
		t.Fatal("expected .part to be moved/cleaned after completion")
	}

	// Pre-populated complete .part should succeed with zero HTTP requests.
	phase.Store(99)
	if err := os.WriteFile(resumePath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	destComplete := filepath.Join(dir, "out", "complete.tar.gz")
	if _, n, err := client.DownloadFile(t.Context(), "/artifacts/devctl/v1.0.0/devctl.tar.gz", destComplete, DownloadOptions{
		ExpectedSHA256: hexSum,
		ExpectedSize:   int64(len(payload)),
		ResumePath:     resumePath,
	}); err != nil || n != int64(len(payload)) {
		t.Fatalf("pre-verified .part failed: n=%d err=%v", n, err)
	}

	// Corrupted pre-existing .part should self-heal by retrying cleanly from byte 0.
	phase.Store(2)
	corrupt := append([]byte("XXXX"), payload[4:100]...)
	if err := os.WriteFile(resumePath, corrupt, 0o600); err != nil {
		t.Fatal(err)
	}
	// Make server return 206 with tail for bytes=100- on first call, then full 200 on clean retry.
	var healCalls atomic.Int32
	healSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := healCalls.Add(1)
		if c == 1 && r.Header.Get("Range") == "bytes=100-" {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 100-%d/%d", len(payload)-1, len(payload)))
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)-100))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload[100:])
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(payload)
	}))
	t.Cleanup(healSrv.Close)
	healClient, err := NewClient(healSrv.URL, healSrv.Client())
	if err != nil {
		t.Fatal(err)
	}
	destHealed := filepath.Join(dir, "out", "healed.tar.gz")
	if _, n, err := healClient.DownloadFile(t.Context(), "/artifacts/devctl/v1.0.0/devctl.tar.gz", destHealed, DownloadOptions{
		ExpectedSHA256: hexSum,
		ExpectedSize:   int64(len(payload)),
		ResumePath:     resumePath,
		InitialBackoff: time.Millisecond,
	}); err != nil || n != int64(len(payload)) {
		t.Fatalf("self-heal failed: n=%d err=%v", n, err)
	}
	healedBytes, err := os.ReadFile(destHealed)
	if err != nil || !bytes.Equal(healedBytes, payload) {
		t.Fatalf("healed payload mismatch: err=%v", err)
	}
}

func TestDownloadFileSafetyGuards(t *testing.T) {
	payload := []byte(strings.Repeat("safe-guard-", 30))
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])

	t.Run("server ignores Range and returns 200 OK without corrupting file", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload[:50])
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
				return
			}
			// Ignore Range header and respond 200 with full body.
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		t.Cleanup(srv.Close)

		c, _ := NewClient(srv.URL, srv.Client())
		dest := filepath.Join(t.TempDir(), "fallback200.bin")
		_, n, err := c.DownloadFile(t.Context(), "/artifacts/a/v1/f.bin", dest, DownloadOptions{
			ExpectedSHA256: hexSum,
			ExpectedSize:   int64(len(payload)),
			InitialBackoff: time.Millisecond,
		})
		if err != nil || n != int64(len(payload)) {
			t.Fatalf("200 fallback failed: n=%d err=%v", n, err)
		}
		got, _ := os.ReadFile(dest)
		if !bytes.Equal(got, payload) {
			t.Fatalf("payload corrupted on 200 fallback: len=%d want=%d", len(got), len(payload))
		}
	})

	t.Run("rejects mismatched Content-Range start or total size", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls.Add(1) == 1 {
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload[:40])
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
				return
			}
			// Maliciously return start=0 on a 206 response.
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-%d/%d", len(payload)-1, len(payload)))
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(payload)
		}))
		t.Cleanup(srv.Close)

		c, _ := NewClient(srv.URL, srv.Client())
		dir := t.TempDir()
		resumePath, _ := ResumePartPath(filepath.Join(dir, "cache"), hexSum)
		dest := filepath.Join(dir, "bad-range.bin")
		if _, _, err := c.DownloadFile(t.Context(), "/artifacts/a/v1/f.bin", dest, DownloadOptions{
			ExpectedSHA256: hexSum,
			ExpectedSize:   int64(len(payload)),
			ResumePath:     resumePath,
			InitialBackoff: time.Millisecond,
		}); err == nil {
			t.Fatal("expected mismatched Content-Range start error")
		}
		if _, err := os.Stat(resumePath); !os.IsNotExist(err) {
			t.Fatal("expected invalid .part to be cleaned up on hard protocol violation")
		}
	})

	t.Run("restarts from 0 if ETag changes mid-download", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch calls.Add(1) {
			case 1:
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.Header().Set("ETag", `"old"`)
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload[:40])
				if f, ok := w.(http.Flusher); ok {
					f.Flush()
				}
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_ = conn.Close()
					}
				}
			case 2:
				// ETag changed to "new" -> client must abort 206 stitch and restart from 0.
				w.Header().Set("ETag", `"new"`)
				w.Header().Set("Content-Range", fmt.Sprintf("bytes 40-%d/%d", len(payload)-1, len(payload)))
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)-40))
				w.WriteHeader(http.StatusPartialContent)
				_, _ = w.Write(payload[40:])
			default:
				if r.Header.Get("Range") != "" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("ETag", `"new"`)
				w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(payload)
			}
		}))
		t.Cleanup(srv.Close)

		c, _ := NewClient(srv.URL, srv.Client())
		dest := filepath.Join(t.TempDir(), "etag.bin")
		if _, n, err := c.DownloadFile(t.Context(), "/artifacts/a/v1/f.bin", dest, DownloadOptions{
			ExpectedSHA256: hexSum,
			ExpectedSize:   int64(len(payload)),
			InitialBackoff: time.Millisecond,
		}); err != nil || n != int64(len(payload)) {
			t.Fatalf("etag change restart failed: n=%d err=%v", n, err)
		}
	})

	t.Run("does not retry 404 and respects context cancellation during backoff", func(t *testing.T) {
		var calls404 atomic.Int32
		srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls404.Add(1)
			w.WriteHeader(http.StatusNotFound)
		}))
		t.Cleanup(srv404.Close)

		c404, _ := NewClient(srv404.URL, srv404.Client())
		if _, _, err := c404.DownloadFile(t.Context(), "/artifacts/a/v1/missing.bin", filepath.Join(t.TempDir(), "m"), DownloadOptions{
			ExpectedSHA256: hexSum,
			InitialBackoff: time.Millisecond,
		}); err == nil {
			t.Fatal("expected 404 error")
		}
		if calls404.Load() != 1 {
			t.Fatalf("expected 1 attempt for 404, got %d", calls404.Load())
		}

		srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		t.Cleanup(srv503.Close)

		ctx, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
		defer cancel()
		c503, _ := NewClient(srv503.URL, srv503.Client())
		start := time.Now()
		if _, _, err := c503.DownloadFile(ctx, "/artifacts/a/v1/f.bin", filepath.Join(t.TempDir(), "c"), DownloadOptions{
			ExpectedSHA256: hexSum,
			InitialBackoff: 5 * time.Second,
			MaxBackoff:     5 * time.Second,
		}); err == nil {
			t.Fatal("expected context deadline exceeded")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("backoff did not cancel promptly: %v", elapsed)
		}
	})

	t.Run("handles 416 completed size and rejects mismatched ExpectedSize", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Range") == fmt.Sprintf("bytes=%d-", len(payload)) {
				w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", len(payload)))
				w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		t.Cleanup(srv.Close)

		c, _ := NewClient(srv.URL, srv.Client())
		dir := t.TempDir()
		cacheDir := filepath.Join(dir, "cache")
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			t.Fatal(err)
		}
		resumePath, _ := ResumePartPath(cacheDir, hexSum)
		if err := os.WriteFile(resumePath, payload, 0o600); err != nil {
			t.Fatal(err)
		}
		// Trigger 416 path by leaving ExpectedSize == 0 so client sends Range: bytes=len-.
		dest := filepath.Join(dir, "416.bin")
		if _, n, err := c.DownloadFile(t.Context(), "/artifacts/a/v1/f.bin", dest, DownloadOptions{
			ExpectedSHA256: hexSum,
			ResumePath:     resumePath,
			InitialBackoff: time.Millisecond,
		}); err != nil || n != int64(len(payload)) {
			t.Fatalf("416 completed check failed: n=%d err=%v", n, err)
		}

		// Mismatched ExpectedSize fails closed.
		if _, _, err := c.DownloadFile(t.Context(), "/artifacts/a/v1/f.bin", filepath.Join(dir, "wrongsize.bin"), DownloadOptions{
			ExpectedSHA256: hexSum,
			ExpectedSize:   int64(len(payload) + 10),
		}); err == nil {
			t.Fatal("expected ExpectedSize mismatch error")
		}
	})

	t.Run("falls back to isolated temp file when ResumePath is locked", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		t.Cleanup(srv.Close)

		dir := t.TempDir()
		cacheDir := filepath.Join(dir, "cache")
		if err := os.MkdirAll(cacheDir, 0o755); err != nil {
			t.Fatal(err)
		}
		resumePath, _ := ResumePartPath(cacheDir, hexSum)
		lockHolder, err := os.OpenFile(resumePath, os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer lockHolder.Close()
		locked, err := tryLockFile(lockHolder)
		if err != nil || !locked {
			t.Fatalf("tryLockFile = (%v, %v)", locked, err)
		}
		defer unlockFile(lockHolder)

		c, _ := NewClient(srv.URL, srv.Client())
		dest := filepath.Join(dir, "out", "concurrent.bin")
		gotSum, n, err := c.DownloadFile(t.Context(), "/artifacts/a/v1/f.bin", dest, DownloadOptions{
			ExpectedSHA256: hexSum,
			ExpectedSize:   int64(len(payload)),
			ResumePath:     resumePath,
		})
		if err != nil || gotSum != hexSum || n != int64(len(payload)) {
			t.Fatalf("locked fallback failed: sum=%q n=%d err=%v", gotSum, n, err)
		}
		if _, err := os.Stat(resumePath); err != nil {
			t.Fatalf("locked resumePath should remain untouched by fallback downloader: %v", err)
		}
	})
}

func TestExtractArchiveFormatsAndSlipProtection(t *testing.T) {
	dir := t.TempDir()

	// .gz single binary
	gzPath := filepath.Join(dir, "mihomo.gz")
	writeGzipFile(t, gzPath, []byte("mihomo-bin"))
	gzOut := filepath.Join(dir, "out-gz")
	extracted, err := ExtractArchive(gzPath, gzOut, "mihomo")
	if err != nil || len(extracted) != 1 || filepath.Base(extracted[0]) != "mihomo" {
		t.Fatalf("ExtractArchive gz: %v, %v", extracted, err)
	}

	// .tar.gz normal archive
	tgzPath := filepath.Join(dir, "app.tar.gz")
	writeTarGz(t, tgzPath, []tarEntry{{name: "bin/pi", body: []byte("pi-bin"), mode: 0o755}})
	tgzOut := filepath.Join(dir, "out-tgz")
	extracted, err = ExtractArchive(tgzPath, tgzOut, "")
	if err != nil || len(extracted) != 1 {
		t.Fatalf("ExtractArchive tar.gz: %v, %v", extracted, err)
	}
	found, err := FindBinary(extracted, "pi", "linux")
	if err != nil || filepath.Base(found) != "pi" {
		t.Fatalf("FindBinary: %q, %v", found, err)
	}

	// .zip with prefixed Windows executable name
	zipPath := filepath.Join(dir, "win.zip")
	writeZipFile(t, zipPath, []zipEntry{{name: "mihomo-windows-amd64-compatible.exe", body: []byte("mz-exe")}})
	zipOut := filepath.Join(dir, "out-zip")
	extracted, err = ExtractArchive(zipPath, zipOut, "")
	if err != nil || len(extracted) != 1 {
		t.Fatalf("ExtractArchive zip: %v, %v", extracted, err)
	}
	foundWin, err := FindBinary(extracted, "mihomo", "windows")
	if err != nil || !strings.HasSuffix(foundWin, ".exe") {
		t.Fatalf("FindBinary windows: %q, %v", foundWin, err)
	}

	// Tar slip rejection
	evilTar := filepath.Join(dir, "evil.tar.gz")
	writeTarGz(t, evilTar, []tarEntry{{name: "../../evil", body: []byte("bad"), mode: 0o644}})
	if _, err := ExtractArchive(evilTar, filepath.Join(dir, "evil-tar-out"), ""); err == nil {
		t.Fatal("expected tar slip rejection")
	}

	// Zip slip rejection
	evilZip := filepath.Join(dir, "evil.zip")
	writeZipFile(t, evilZip, []zipEntry{{name: "../escape.exe", body: []byte("bad")}})
	if _, err := ExtractArchive(evilZip, filepath.Join(dir, "evil-zip-out"), ""); err == nil {
		t.Fatal("expected zip slip rejection")
	}

	// AtomicInstallFile
	dest := filepath.Join(dir, "final", "mihomo")
	if err := AtomicInstallFile(found, dest, 0o755); err != nil {
		t.Fatalf("AtomicInstallFile: %v", err)
	}
	gotBody, err := os.ReadFile(dest)
	if err != nil || string(gotBody) != "pi-bin" {
		t.Fatalf("installed content = %q, %v", gotBody, err)
	}
}

type tarEntry struct {
	name string
	body []byte
	mode int64
}

type zipEntry struct {
	name string
	body []byte
}

func writeGzipFile(t *testing.T, path string, data []byte) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeTarGz(t *testing.T, path string, entries []tarEntry) {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		hdr := &tar.Header{
			Name: e.name,
			Mode: e.mode,
			Size: int64(len(e.body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeZipFile(t *testing.T, path string, entries []zipEntry) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.Create(e.name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(e.body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}
