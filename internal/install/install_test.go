package install

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"devctl/internal/artifact"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestRunInstallMihomoAndPi(t *testing.T) {
	mihomoGz := gzipBytes(t, []byte("mihomo-binary"))
	mihomoSum := sha256Hex(mihomoGz)

	piTgz := tarGzBytes(t, map[string][]byte{
		"pi/pi":           []byte("pi-binary"),
		"pi/package.json": []byte(`{"name":"pi"}`),
	})
	piSum := sha256Hex(piTgz)

	winZip := zipBytes(t, map[string][]byte{
		"mihomo-windows-amd64-compatible.exe": []byte("win-mihomo"),
	})
	winSum := sha256Hex(winZip)

	piWinZip := zipBytes(t, map[string][]byte{
		"pi/pi.exe":       []byte("win-pi-binary"),
		"pi/package.json": []byte(`{"name":"pi","os":"windows"}`),
	})
	piWinSum := sha256Hex(piWinZip)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/mihomo":
			_ = json.NewEncoder(w).Encode(artifact.Detail{
				Name:   "mihomo",
				Source: "manifest",
				Latest: "v1.19.34",
				Versions: []artifact.Version{{
					Version: "v1.19.34",
					Files: []artifact.File{
						{
							Name:        "mihomo-darwin-arm64-v1.19.34.gz",
							OS:          "darwin",
							Arch:        "arm64",
							DownloadURL: "/artifacts/mihomo/v1.19.34/mihomo-darwin-arm64-v1.19.34.gz",
							SHA256:      mihomoSum,
						},
						{
							Name:        "mihomo-windows-amd64-compatible-v1.19.34.zip",
							OS:          "windows",
							Arch:        "amd64",
							DownloadURL: "/artifacts/mihomo/v1.19.34/mihomo-windows-amd64-compatible-v1.19.34.zip",
							SHA256:      winSum,
						},
					},
				}},
			})
		case "/artifacts/mihomo/v1.19.34/mihomo-darwin-arm64-v1.19.34.gz":
			_, _ = w.Write(mihomoGz)
		case "/artifacts/mihomo/v1.19.34/mihomo-windows-amd64-compatible-v1.19.34.zip":
			_, _ = w.Write(winZip)
		case "/artifacts/pi":
			_ = json.NewEncoder(w).Encode(artifact.Detail{
				Name:   "pi",
				Source: "manifest",
				Latest: "v1.7.0",
				Versions: []artifact.Version{{
					Version: "v1.7.0",
					Files: []artifact.File{
						{
							Name:        "pi-linux-x64.tar.gz",
							OS:          "linux",
							Arch:        "amd64",
							SHA256:      piSum,
							DownloadURL: "/artifacts/pi/v1.7.0/pi-linux-x64.tar.gz",
						},
						{
							Name:        "pi-windows-x64.zip",
							OS:          "windows",
							Arch:        "amd64",
							SHA256:      piWinSum,
							DownloadURL: "/artifacts/pi/v1.7.0/pi-windows-x64.zip",
						},
					},
				}},
			})
		case "/artifacts/pi/v1.7.0/pi-linux-x64.tar.gz":
			_, _ = w.Write(piTgz)
		case "/artifacts/pi/v1.7.0/pi-windows-x64.zip":
			_, _ = w.Write(piWinZip)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cfgDir := t.TempDir()
	var out bytes.Buffer

	resM, err := Run(context.Background(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "mihomo",
		GOOS:        "darwin",
		GOARCH:      "arm64",
		Out:         &out,
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("install mihomo failed: %v", err)
	}
	wantMPath := filepath.Join(cfgDir, "apps", "mihomo", "mihomo")
	if resM.SHA256 != mihomoSum || resM.Path != wantMPath || !strings.Contains(out.String(), "(verified)") {
		t.Fatalf("unexpected mihomo result: %+v, out=%q", resM, out.String())
	}
	if strings.Contains(out.String(), "to your PATH") {
		t.Fatalf("unexpected PATH note in output: %q", out.String())
	}
	gotM, err := os.ReadFile(wantMPath)
	if err != nil || string(gotM) != "mihomo-binary" {
		t.Fatalf("installed mihomo = %q, %v", gotM, err)
	}

	// Bundle install for pi
	resP, err := Run(context.Background(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "pi",
		GOOS:        "linux",
		GOARCH:      "amd64",
		Out:         &out,
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("install pi failed: %v", err)
	}
	wantPPath := filepath.Join(cfgDir, "apps", "pi", "pi")
	if resP.SHA256 != piSum || resP.Path != wantPPath {
		t.Fatalf("unexpected pi result: %+v", resP)
	}
	gotP, err := os.ReadFile(wantPPath)
	if err != nil || string(gotP) != "pi-binary" {
		t.Fatalf("installed pi = %q, %v", gotP, err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "apps", "pi", "package.json")); err != nil {
		t.Fatalf("expected bundle sibling file: %v", err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "tools")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no legacy tools directory, got err=%v", err)
	}

	// Windows zip install for mihomo
	if _, err := Run(context.Background(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "mihomo",
		GOOS:        "windows",
		GOARCH:      "amd64",
		HTTPClient:  srv.Client(),
	}); err != nil {
		t.Fatalf("install mihomo windows failed: %v", err)
	}
	gotWin, err := os.ReadFile(filepath.Join(cfgDir, "apps", "mihomo", "mihomo.exe"))
	if err != nil || string(gotWin) != "win-mihomo" {
		t.Fatalf("installed win mihomo = %q, %v", gotWin, err)
	}

	// Windows multi-file zip install for pi (no symlinks)
	resPiWin, err := Run(context.Background(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "pi",
		GOOS:        "windows",
		GOARCH:      "amd64",
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("install pi windows failed: %v", err)
	}
	wantPiWinPath := filepath.Join(cfgDir, "apps", "pi", "pi.exe")
	if resPiWin.Path != wantPiWinPath {
		t.Fatalf("unexpected win pi path: %q", resPiWin.Path)
	}
	gotPiWin, err := os.ReadFile(wantPiWinPath)
	if err != nil || string(gotPiWin) != "win-pi-binary" {
		t.Fatalf("installed win pi = %q, %v", gotPiWin, err)
	}
	if _, err := os.Stat(filepath.Join(cfgDir, "apps", "pi", "package.json")); err != nil {
		t.Fatalf("expected win bundle sibling file: %v", err)
	}

	// Bad explicit sha256 fails
	if _, err := Run(context.Background(), Options{
		Coordinator:    srv.URL,
		ConfigDir:      cfgDir,
		Tool:           "mihomo",
		GOOS:           "darwin",
		GOARCH:         "arm64",
		ExpectedSHA256: strings.Repeat("f", 64),
		HTTPClient:     srv.Client(),
	}); err == nil {
		t.Fatal("expected sha256 mismatch error")
	}

	// Unsupported tool fails
	if _, err := Run(context.Background(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "curl",
	}); err == nil {
		t.Fatal("expected unsupported tool error")
	}
}

func TestRunInstallResumesViaOptionBCache(t *testing.T) {
	bin := gzipBytes(t, []byte(strings.Repeat("mihomo-resumed-", 20)))
	sum := sha256Hex(bin)

	var attempts int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/mihomo":
			_ = json.NewEncoder(w).Encode(artifact.Detail{
				Name:   "mihomo",
				Source: "manifest",
				Latest: "v1.19.34",
				Versions: []artifact.Version{{
					Version: "v1.19.34",
					Files: []artifact.File{{
						Name:        "mihomo-linux-amd64.gz",
						OS:          "linux",
						Arch:        "amd64",
						Size:        int64(len(bin)),
						DownloadURL: "/artifacts/mihomo/v1.19.34/mihomo-linux-amd64.gz",
						SHA256:      sum,
					}},
				}},
			})
		case "/artifacts/mihomo/v1.19.34/mihomo-linux-amd64.gz":
			attempts++
			if attempts == 1 {
				w.Header().Set("Content-Length", strconv.Itoa(len(bin)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(bin[:30])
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
			if r.Header.Get("Range") != "bytes=30-" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 30-%d/%d", len(bin)-1, len(bin)))
			w.Header().Set("Content-Length", strconv.Itoa(len(bin)-30))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(bin[30:])
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cfgDir := t.TempDir()
	res, err := Run(t.Context(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "mihomo",
		GOOS:        "linux",
		GOARCH:      "amd64",
		HTTPClient:  srv.Client(),
	})
	if err != nil || res.SHA256 != sum || attempts != 2 {
		t.Fatalf("install resume = (%+v, attempts=%d, err=%v)", res, attempts, err)
	}
	cacheEntries, err := os.ReadDir(filepath.Join(cfgDir, "cache", "downloads"))
	if err != nil || len(cacheEntries) != 0 {
		t.Fatalf("expected empty download cache after completion, got %v, err=%v", cacheEntries, err)
	}
}

func TestEnsureAppAndDownloadData(t *testing.T) {
	mihomoGz := gzipBytes(t, []byte("mihomo-bin"))
	mihomoSum := sha256Hex(mihomoGz)
	tmplBody := []byte("mode: rule\nproxies: []\n")
	tmplSum := sha256Hex(tmplBody)
	mrsBody := []byte("mrs-bytes")
	mrsSum := sha256Hex(mrsBody)

	var mihomoHits, dataHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/mihomo":
			mihomoHits++
			_ = json.NewEncoder(w).Encode(artifact.Detail{
				Name:   "mihomo",
				Source: "manifest",
				Type:   artifact.TypeApp,
				Latest: "v1.19.34",
				Versions: []artifact.Version{{
					Version: "v1.19.34",
					Files: []artifact.File{{
						Name:        "mihomo-linux-amd64-v1.19.34.gz",
						Size:        int64(len(mihomoGz)),
						OS:          "linux",
						Arch:        "amd64",
						DownloadURL: "/artifacts/mihomo/v1.19.34/mihomo-linux-amd64-v1.19.34.gz",
						SHA256:      mihomoSum,
					}},
				}},
			})
		case "/artifacts/mihomo/v1.19.34/mihomo-linux-amd64-v1.19.34.gz":
			_, _ = w.Write(mihomoGz)
		case "/artifacts/mihomo-cfg":
			dataHits++
			_ = json.NewEncoder(w).Encode(artifact.Detail{
				Name:   "mihomo-cfg",
				Source: "manifest",
				Type:   artifact.TypeData,
				Latest: "v2026.11.30",
				Versions: []artifact.Version{{
					Version: "v2026.11.30",
					Files: []artifact.File{
						{
							Name:        "config.template.yaml",
							Size:        int64(len(tmplBody)),
							DownloadURL: "/artifacts/mihomo-cfg/v2026.11.30/config.template.yaml",
							SHA256:      tmplSum,
						},
						{
							Name:        "cn-domain.mrs",
							Size:        int64(len(mrsBody)),
							DownloadURL: "/artifacts/mihomo-cfg/v2026.11.30/cn-domain.mrs",
							SHA256:      mrsSum,
						},
					},
				}},
			})
		case "/artifacts/mihomo-cfg/v2026.11.30/config.template.yaml":
			_, _ = w.Write(tmplBody)
		case "/artifacts/mihomo-cfg/v2026.11.30/cn-domain.mrs":
			_, _ = w.Write(mrsBody)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cfgDir := t.TempDir()
	binPath, err := EnsureApp(t.Context(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "mihomo",
		GOOS:        "linux",
		GOARCH:      "amd64",
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("EnsureApp first call failed: %v", err)
	}
	if binPath != filepath.Join(cfgDir, "apps", "mihomo", "mihomo") || mihomoHits != 1 {
		t.Fatalf("EnsureApp = %q, hits=%d", binPath, mihomoHits)
	}
	// Second call finds installed binary without hitting coordinator.
	binPath2, err := EnsureApp(t.Context(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "mihomo",
		GOOS:        "linux",
		GOARCH:      "amd64",
		HTTPClient:  srv.Client(),
	})
	if err != nil || binPath2 != binPath || mihomoHits != 1 {
		t.Fatalf("EnsureApp second call = (%q, %v), hits=%d", binPath2, err, mihomoHits)
	}

	// DownloadData installs loose files to DestDir and skips already-matching files.
	destDir := filepath.Join(cfgDir, "persist", "mihomo")
	res, err := DownloadData(t.Context(), DataOptions{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Artifact:    "mihomo-cfg",
		DestDir:     destDir,
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("DownloadData failed: %v", err)
	}
	if len(res.Files) != 2 || dataHits != 1 {
		t.Fatalf("DownloadData res = %+v, hits=%d", res, dataHits)
	}
	gotTmpl, err := os.ReadFile(filepath.Join(destDir, "config.template.yaml"))
	if err != nil || !bytes.Equal(gotTmpl, tmplBody) {
		t.Fatalf("template mismatch: %q, %v", gotTmpl, err)
	}
	gotMrs, err := os.ReadFile(filepath.Join(destDir, "cn-domain.mrs"))
	if err != nil || !bytes.Equal(gotMrs, mrsBody) {
		t.Fatalf("mrs mismatch: %q, %v", gotMrs, err)
	}

	// Wrong type rejected.
	if _, err := DownloadData(t.Context(), DataOptions{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Artifact:    "mihomo",
		DestDir:     destDir,
		HTTPClient:  srv.Client(),
	}); err == nil || !strings.Contains(err.Error(), "expected \"data\"") {
		t.Fatalf("expected type mismatch error, got %v", err)
	}
}

func TestRunInstallReplacesExistingBundle(t *testing.T) {
	piTgz := tarGzBytes(t, map[string][]byte{
		"pi/pi":           []byte("new-pi"),
		"pi/package.json": []byte(`{"name":"pi"}`),
	})
	piSum := sha256Hex(piTgz)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/pi":
			_ = json.NewEncoder(w).Encode(artifact.Detail{
				Name:   "pi",
				Source: "manifest",
				Type:   artifact.TypeApp,
				Latest: "v1.7.0",
				Versions: []artifact.Version{{
					Version: "v1.7.0",
					Files: []artifact.File{{
						Name:        "pi-linux-x64.tar.gz",
						OS:          "linux",
						Arch:        "amd64",
						DownloadURL: "/artifacts/pi/v1.7.0/pi-linux-x64.tar.gz",
						SHA256:      piSum,
					}},
				}},
			})
		case "/artifacts/pi/v1.7.0/pi-linux-x64.tar.gz":
			_, _ = w.Write(piTgz)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	cfgDir := t.TempDir()
	piDir := filepath.Join(cfgDir, "apps", "pi")
	if err := os.MkdirAll(piDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(piDir, "stale.txt"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}

	resPi, err := Run(t.Context(), Options{
		Coordinator: srv.URL,
		ConfigDir:   cfgDir,
		Tool:        "pi",
		GOOS:        "linux",
		GOARCH:      "amd64",
		HTTPClient:  srv.Client(),
	})
	if err != nil {
		t.Fatalf("Run pi over existing bundle failed: %v", err)
	}
	if resPi.Path != filepath.Join(piDir, "pi") {
		t.Fatalf("pi path = %q", resPi.Path)
	}
	if _, err := os.Stat(filepath.Join(piDir, "stale.txt")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected stale.txt removed, got err=%v", err)
	}
	if _, err := os.Stat(filepath.Join(piDir, "package.json")); err != nil {
		t.Fatalf("expected package.json present, got err=%v", err)
	}
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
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

func zipBytes(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}
