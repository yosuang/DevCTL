package update

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"devctl/internal/artifact"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCompareSemver(t *testing.T) {
	if cmp, ok := CompareSemver("v0.0.2", "v0.1.0"); !ok || cmp != -1 {
		t.Fatalf("v0.0.2 vs v0.1.0 = (%d, %v)", cmp, ok)
	}
	if cmp, ok := CompareSemver("v1.2.0", "1.2.0"); !ok || cmp != 0 {
		t.Fatalf("v1.2.0 vs 1.2.0 = (%d, %v)", cmp, ok)
	}
	if cmp, ok := CompareSemver("v2.0.0", "v1.9.9"); !ok || cmp != 1 {
		t.Fatalf("v2.0.0 vs v1.9.9 = (%d, %v)", cmp, ok)
	}
	if _, ok := CompareSemver("DEV", "v0.1.0"); ok {
		t.Fatal("DEV should not parse as semver")
	}
}

func TestRunUpdateCheckAndReplace(t *testing.T) {
	newArchive := tarGzBytes(t, map[string][]byte{
		"devctl_0.3.0_linux_amd64/bin/devctl": []byte("new-devctl-binary"),
	})
	sum := sha256.Sum256(newArchive)
	hexSum := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/devctl":
			_ = json.NewEncoder(w).Encode(artifact.Detail{
				Name:   "devctl",
				Source: "manifest",
				Latest: "v0.3.0",
				Versions: []artifact.Version{{
					Version: "v0.3.0",
					Files: []artifact.File{
						{
							Name:        "devctl_0.3.0_linux_amd64.tar.gz",
							OS:          "linux",
							Arch:        "amd64",
							SHA256:      hexSum,
							DownloadURL: "/artifacts/devctl/v0.3.0/devctl_0.3.0_linux_amd64.tar.gz",
						},
					},
				}},
			})
		case "/artifacts/devctl/v0.3.0/devctl_0.3.0_linux_amd64.tar.gz":
			_, _ = w.Write(newArchive)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	exePath := filepath.Join(t.TempDir(), "devctl")
	if err := os.WriteFile(exePath, []byte("old-devctl"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Up-to-date short circuit
	var out bytes.Buffer
	upToDateRes, err := Run(context.Background(), Options{
		Coordinator:    srv.URL,
		CurrentVersion: "v0.3.0",
		ExecutablePath: exePath,
		GOOS:           "linux",
		GOARCH:         "amd64",
		Out:            &out,
		HTTPClient:     srv.Client(),
	})
	if err != nil || !upToDateRes.UpToDate || upToDateRes.Updated {
		t.Fatalf("upToDate = (%+v, %v)", upToDateRes, err)
	}

	// Check-only mode
	out.Reset()
	checkRes, err := Run(context.Background(), Options{
		Coordinator:    srv.URL,
		CurrentVersion: "v0.0.2",
		ExecutablePath: exePath,
		GOOS:           "linux",
		GOARCH:         "amd64",
		CheckOnly:      true,
		Out:            &out,
		HTTPClient:     srv.Client(),
	})
	if err != nil || checkRes.Updated || checkRes.UpToDate || !strings.Contains(out.String(), "v0.3.0") {
		t.Fatalf("check = (%+v, %q, %v)", checkRes, out.String(), err)
	}

	// Full update replaces executable atomically with manifest SHA-256 verification
	out.Reset()
	updRes, err := Run(context.Background(), Options{
		Coordinator:    srv.URL,
		CurrentVersion: "DEV",
		ExecutablePath: exePath,
		GOOS:           "linux",
		GOARCH:         "amd64",
		Out:            &out,
		HTTPClient:     srv.Client(),
	})
	if err != nil || !updRes.Updated || updRes.SHA256 != hexSum || !strings.Contains(out.String(), "(verified)") {
		t.Fatalf("update = (%+v, out=%q, %v)", updRes, out.String(), err)
	}
	got, err := os.ReadFile(exePath)
	if err != nil || string(got) != "new-devctl-binary" {
		t.Fatalf("replaced exe = %q, %v", got, err)
	}
}

func TestRunUpdateResumesWithRange(t *testing.T) {
	newArchive := tarGzBytes(t, map[string][]byte{
		"devctl_0.3.1_linux_amd64/bin/devctl": []byte("resumed-devctl-binary"),
	})
	sum := sha256.Sum256(newArchive)
	hexSum := hex.EncodeToString(sum[:])

	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/devctl":
			_ = json.NewEncoder(w).Encode(artifact.Detail{
				Name:   "devctl",
				Source: "manifest",
				Latest: "v0.3.1",
				Versions: []artifact.Version{{
					Version: "v0.3.1",
					Files: []artifact.File{{
						Name:        "devctl_0.3.1_linux_amd64.tar.gz",
						OS:          "linux",
						Arch:        "amd64",
						Size:        int64(len(newArchive)),
						SHA256:      hexSum,
						DownloadURL: "/artifacts/devctl/v0.3.1/devctl_0.3.1_linux_amd64.tar.gz",
					}},
				}},
			})
		case "/artifacts/devctl/v0.3.1/devctl_0.3.1_linux_amd64.tar.gz":
			attempts++
			if attempts == 1 {
				w.Header().Set("Content-Length", strconv.Itoa(len(newArchive)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(newArchive[:24])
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
			if r.Header.Get("Range") != "bytes=24-" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 24-%d/%d", len(newArchive)-1, len(newArchive)))
			w.Header().Set("Content-Length", strconv.Itoa(len(newArchive)-24))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(newArchive[24:])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	exePath := filepath.Join(dir, "devctl")
	if err := os.WriteFile(exePath, []byte("old-devctl"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := Run(t.Context(), Options{
		Coordinator:    srv.URL,
		ConfigDir:      dir,
		CurrentVersion: "v0.3.0",
		ExecutablePath: exePath,
		GOOS:           "linux",
		GOARCH:         "amd64",
		HTTPClient:     srv.Client(),
	})
	if err != nil || !res.Updated || res.SHA256 != hexSum || attempts != 2 {
		t.Fatalf("update resume = (%+v, attempts=%d, err=%v)", res, attempts, err)
	}
	got, err := os.ReadFile(exePath)
	if err != nil || string(got) != "resumed-devctl-binary" {
		t.Fatalf("replaced exe = %q, %v", got, err)
	}
}

func tarGzBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for name, body := range files {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
