package artifact

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseOrigin(t *testing.T) {
	valid := []struct {
		in   string
		want string
	}{
		{"https://devctl-coordinator.yosuang.workers.dev/", "https://devctl-coordinator.yosuang.workers.dev"},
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
			_, _ = w.Write([]byte(`{"source":"manifest","items":[{"name":"pi","href":"/artifacts/pi","latest":"v1.7.0"}]}`))
		case "/artifacts/pi":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{
				"name":"pi",
				"source":"manifest",
				"latest":"v1.7.0",
				"versions":[
					{"version":"v1.7.0","files":[
						{"name":"pi-darwin-arm64.tar.gz","size":21,"sha256":"` + hexSum + `","os":"darwin","arch":"arm64","download_url":"/artifacts/pi/v1.7.0/pi-darwin-arm64.tar.gz"}
					]}
				]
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
	if err != nil || len(idx.Items) != 1 || idx.Items[0].Latest != "v1.7.0" {
		t.Fatalf("List: %+v, %v", idx, err)
	}
	detail, err := client.Detail(context.Background(), "pi")
	if err != nil || detail.Latest != "v1.7.0" {
		t.Fatalf("Detail: %+v, %v", detail, err)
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
