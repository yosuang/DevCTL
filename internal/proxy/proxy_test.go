package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"devctl/internal/pair"
)

// exampleURI is a test fixture, not a production credential.
const exampleURI = "hysteria2://example-auth-not-a-secret@192.0.2.1:443/?sni=example.invalid"

const exampleAuth = "example-auth-not-a-secret"

var (
	corePath  string
	listenRE  = regexp.MustCompile(`listening 127\.0\.0\.1:([1-9][0-9]*)`)
	localCall = regexp.MustCompile(`local\("([a-z0-9_]+)"`)
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "devctl-proxy-core")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o700); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(src, "go.mod"), []byte("module core\n\ngo 1.26.3\n"), 0o600); err != nil {
		panic(err)
	}
	if err := os.WriteFile(filepath.Join(src, "main.go"), []byte(coreProgram), 0o600); err != nil {
		panic(err)
	}
	corePath = filepath.Join(dir, "core")
	if runtime.GOOS == "windows" {
		corePath += ".exe"
	}
	cmd := exec.Command("go", "build", "-o", corePath, ".")
	cmd.Dir = src
	cmd.Env = append(withoutGOFLAGS(os.Environ()), "CGO_ENABLED=0", "GO111MODULE=on")
	out, err := cmd.CombinedOutput()
	if err != nil {
		panic(string(out) + err.Error())
	}
	os.Exit(m.Run())
}

func TestLocalCodesMatchVocabulary(t *testing.T) {
	var vocab struct {
		Errors struct {
			Local []string `json:"local"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(readVocabulary(t), &vocab); err != nil {
		t.Fatal(err)
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	entries, err := os.ReadDir(filepath.Dir(file))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		body, err := os.ReadFile(filepath.Join(filepath.Dir(file), name))
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range localCall.FindAllSubmatch(body, -1) {
			code := string(match[1])
			found[code] = true
			if !slices.Contains(vocab.Errors.Local, code) {
				t.Fatalf("%s uses unknown code %s", name, code)
			}
		}
	}
	for _, code := range []string{"core_missing", "uri_invalid", "uri_unsupported", "copy_incomplete"} {
		if !found[code] {
			t.Fatalf("missing %s", code)
		}
	}
}

func TestStartListensStatusAndStopKeepsPersist(t *testing.T) {
	dir := t.TempDir()
	keep(t, dir)
	useCore(t, "listen")
	writeTestTemplate(t, dir)

	out, err := callStartOpts(t, StartOptions{
		ConfigDir: dir,
		CorePath:  corePath,
		Direct:    true,
		In:        strings.NewReader(exampleURI),
		TUN:       TUNOff,
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	port := listenPort(t, out)
	if !strings.Contains(out, "tun=disabled") || !strings.Contains(out, "export http_proxy=http://127.0.0.1:"+strconv.Itoa(port)) {
		t.Fatalf("unexpected start output: %s", out)
	}
	if strings.Contains(out, exampleAuth) {
		t.Fatal("start output leaked credential")
	}

	report := readReport(t)
	assertChildContract(t, report, port)
	assertRuntimeMode(t, dir)

	if _, statErr := os.Stat(filepath.Join(mihomoConfigDir(dir), "config.yaml")); !os.IsNotExist(statErr) {
		t.Fatalf("node config.yaml should not be persisted in config dir while running: %v", statErr)
	}

	var statusOut bytes.Buffer
	if err := Status(t.Context(), dir, &statusOut); err != nil {
		t.Fatalf("Status running: %v", err)
	}
	if !strings.Contains(statusOut.String(), "Proxy is running") || !strings.Contains(statusOut.String(), "127.0.0.1:"+strconv.Itoa(port)) {
		t.Fatalf("unexpected status output: %s", statusOut.String())
	}

	// Second Start adopts the already-running core without re-spawning.
	out2, err := callStartOpts(t, StartOptions{ConfigDir: dir, CorePath: corePath, TUN: TUNOff})
	if err != nil || readRuns(t) != 1 || !strings.Contains(out2, strconv.Itoa(port)) {
		t.Fatalf("adopt failed: err=%v runs=%d out=%q", err, readRuns(t), out2)
	}

	if got, want := activeRuntimeDir(dir), filepath.Join(mihomoPersistDir(dir), "runtime"); got != want {
		t.Fatalf("activeRuntimeDir = %q, want %q", got, want)
	}
	if got, want := mihomoConfigDir(dir), filepath.Join(mihomoPersistDir(dir), "config"); got != want {
		t.Fatalf("mihomoConfigDir = %q, want %q", got, want)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "proxy")); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected legacy proxy dir: %v", statErr)
	}

	stopOut, err := callStop(t, dir)
	if err != nil || strings.TrimSpace(stopOut) != "stopped" {
		t.Fatalf("Stop: %v out=%q", err, stopOut)
	}
	if _, statErr := os.Stat(activeRuntimeDir(dir)); !os.IsNotExist(statErr) {
		t.Fatal("runtime dir should be deleted after Stop")
	}
	if _, statErr := os.Stat(filepath.Join(mihomoConfigDir(dir), "config.template.yaml")); statErr != nil {
		t.Fatalf("config.template.yaml should be kept after Stop: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(mihomoConfigDir(dir), "config.yaml")); !os.IsNotExist(statErr) {
		t.Fatalf("node config.yaml should not remain after Stop: %v", statErr)
	}
}

func TestExitCoreIsNotListeningAndCleansRuntime(t *testing.T) {
	dir := t.TempDir()
	keep(t, dir)
	useCore(t, "exit")
	writeTestTemplate(t, dir)

	wantPort, err := findAvailableMixedPort(27890)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := callStartOpts(t, StartOptions{
		ConfigDir: dir,
		CorePath:  corePath,
		Port:      wantPort,
		TUN:       TUNOff,
		Direct:    true,
		In:        strings.NewReader(exampleURI),
	}); err == nil {
		t.Fatal("expected start failure when core exits early")
	}
	report := readReport(t)
	assertChildContract(t, report, wantPort)
	if _, statErr := os.Stat(activeRuntimeDir(dir)); !os.IsNotExist(statErr) {
		t.Fatal("runtime dir remains after failed start")
	}
}

func TestStartPortAutoIncrementWhenBusy(t *testing.T) {
	dir := t.TempDir()
	keep(t, dir)
	useCore(t, "listen")
	writeTestTemplate(t, dir)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busyPort := ln.Addr().(*net.TCPAddr).Port

	out, err := callStartOpts(t, StartOptions{
		ConfigDir: dir,
		CorePath:  corePath,
		Port:      busyPort,
		TUN:       TUNOff,
		Direct:    true,
		In:        strings.NewReader(exampleURI),
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _, _ = callStop(t, dir) }()

	gotPort := listenPort(t, out)
	if gotPort == busyPort {
		t.Fatalf("expected port increment past busy port %d", busyPort)
	}
}

func TestAdaptiveTUNBehavior(t *testing.T) {
	prevCheck := tunPrivilegeCheck
	t.Cleanup(func() { tunPrivilegeCheck = prevCheck })

	t.Run("auto_without_privilege_falls_back_with_hint", func(t *testing.T) {
		tunPrivilegeCheck = func(string) bool { return false }
		dir := t.TempDir()
		keep(t, dir)
		useCore(t, "listen")
		writeTestTemplate(t, dir)

		out, err := callStartOpts(t, StartOptions{
			ConfigDir: dir,
			CorePath:  corePath,
			TUN:       TUNAuto,
			Direct:    true,
			In:        strings.NewReader(exampleURI),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _, _ = callStop(t, dir) }()
		if !strings.Contains(out, "tun=disabled") || !strings.Contains(out, "--tun=require") {
			t.Fatalf("expected fallback hint, got: %s", out)
		}
	})

	t.Run("require_without_privilege_fails", func(t *testing.T) {
		tunPrivilegeCheck = func(string) bool { return false }
		dir := t.TempDir()
		keep(t, dir)
		useCore(t, "listen")
		writeTestTemplate(t, dir)

		_, err := callStartOpts(t, StartOptions{
			ConfigDir: dir,
			CorePath:  corePath,
			TUN:       TUNRequire,
			Direct:    true,
			In:        strings.NewReader(exampleURI),
		})
		if err == nil || !strings.Contains(err.Error(), "TUN mode requires elevated privileges") {
			t.Fatalf("expected privilege error, got: %v", err)
		}
	})

	t.Run("auto_with_privilege_runtime_tun_failure_falls_back", func(t *testing.T) {
		tunPrivilegeCheck = func(string) bool { return true }
		dir := t.TempDir()
		keep(t, dir)
		useCore(t, "tun-fail")
		writeTestTemplate(t, dir)

		out, err := callStartOpts(t, StartOptions{
			ConfigDir: dir,
			CorePath:  corePath,
			TUN:       TUNAuto,
			Direct:    true,
			In:        strings.NewReader(exampleURI),
		})
		if err != nil {
			t.Fatalf("expected runtime TUN fallback to succeed, got: %v", err)
		}
		defer func() { _, _ = callStop(t, dir) }()
		if !strings.Contains(out, "tun=disabled") || readRuns(t) != 2 {
			t.Fatalf("expected 2 runs and tun=disabled fallback, runs=%d out=%s", readRuns(t), out)
		}
	})
}

func TestStartDownloadsMihomoCfgAndUsesAcquireFunc(t *testing.T) {
	tmplContent := []byte("mode: rule\nproxy-groups:\n  - name: PROXY\n    type: select\n    proxies:\n      - __PROXIES__\nrules:\n  - MATCH,PROXY\n")
	sum := sha256.Sum256(tmplContent)
	shaHex := hex.EncodeToString(sum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/artifacts/mihomo-cfg":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"source": "manifest",
				"name":   "mihomo-cfg",
				"type":   "data",
				"latest": "1.0.0",
				"versions": []map[string]any{{
					"version": "1.0.0",
					"files": []map[string]any{{
						"name":         "config.template.yaml",
						"download_url": "/artifacts/mihomo-cfg/1.0.0/files/config.template.yaml",
						"sha256":       shaHex,
						"size":         len(tmplContent),
					}},
				}},
			})
		case "/artifacts/mihomo-cfg/1.0.0/files/config.template.yaml":
			_, _ = w.Write(tmplContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	keep(t, dir)
	useCore(t, "listen")

	out, err := callStartOpts(t, StartOptions{
		Coordinator: srv.URL,
		ConfigDir:   dir,
		CorePath:    corePath,
		TUN:         TUNOff,
		HTTPClient:  srv.Client(),
		AcquireFunc: func(_ context.Context, _ pair.AcquireOptions) ([]byte, error) {
			return []byte(exampleURI), nil
		},
	})
	if err != nil {
		t.Fatalf("Start with artifact download + AcquireFunc: %v", err)
	}
	defer func() { _, _ = callStop(t, dir) }()

	if _, err := os.Stat(filepath.Join(mihomoConfigDir(dir), "config.template.yaml")); err != nil {
		t.Fatalf("config.template.yaml missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(mihomoConfigDir(dir), "config.yaml")); !os.IsNotExist(err) {
		t.Fatalf("node config.yaml should not be persisted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(activeRuntimeDir(dir), "config.yaml")); err != nil {
		t.Fatalf("runtime config.yaml missing: %v", err)
	}
	if !strings.Contains(out, "listening 127.0.0.1:") {
		t.Fatalf("unexpected output: %s", out)
	}
}

func writeTestTemplate(t *testing.T, configDir string) {
	t.Helper()
	cfgDir := mihomoConfigDir(configDir)
	if err := os.MkdirAll(cfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	tmpl := "mode: rule\nlog-level: info\nrules:\n  - MATCH,PROXY\n"
	if err := os.WriteFile(filepath.Join(cfgDir, "config.template.yaml"), []byte(tmpl), 0o600); err != nil {
		t.Fatal(err)
	}
}

func keep(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("APPDATA", dir)
	t.Setenv("USERPROFILE", dir)
}

func useCore(t *testing.T, behavior string) {
	t.Helper()
	dir := filepath.Dir(corePath)
	_ = os.Remove(filepath.Join(dir, "runs"))
	_ = os.Remove(filepath.Join(dir, "report.json"))
	if err := os.WriteFile(filepath.Join(dir, "behavior"), []byte(behavior+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func readRuns(t *testing.T) int {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(corePath), "runs"))
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(raw)))
	return n
}

func readRuntimePID(t *testing.T, configDir string) int {
	t.Helper()
	pid, ok := readPID(filepath.Join(activeRuntimeDir(configDir), "pid"))
	if !ok {
		t.Fatal("missing runtime pid")
	}
	return pid
}

func processAlive(pid int) bool {
	alive, _ := inspect(pid)
	return alive
}

func callStartOpts(t *testing.T, opts StartOptions) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	opts.Out = &buf
	err := Start(t.Context(), opts)
	return buf.String(), err
}

func callStop(t *testing.T, dir string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	err := Stop(t.Context(), dir, &buf)
	return buf.String(), err
}

func listenPort(t *testing.T, out string) int {
	t.Helper()
	m := listenRE.FindStringSubmatch(out)
	if len(m) != 2 {
		t.Fatalf("missing listening port in %q", out)
	}
	p, err := strconv.Atoi(m[1])
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func assertChildContract(t *testing.T, report coreReport, port int) {
	t.Helper()
	if len(report.Args) != 5 || !samePath(report.Args[0], corePath) || report.Args[1] != "-d" || report.Args[3] != "-f" {
		t.Fatalf("unexpected args: %v (corePath=%s)", report.Args, corePath)
	}
	if !strings.HasSuffix(report.Args[4], filepath.Join("runtime", "config.yaml")) || !strings.Contains(report.Args[2], filepath.Join("persist", "mihomo", "config")) {
		t.Fatalf("unexpected argv paths: %v", report.Args)
	}
	for _, arg := range report.Args {
		assertClean(t, arg)
	}
	for _, item := range report.Env {
		if strings.HasPrefix(item, "CLASH_") || strings.Contains(item, "0.0.0.0:9090") || strings.Contains(item, "HOME=") {
			t.Fatalf("disallowed env var %s", item)
		}
		assertClean(t, item)
	}
	item := proxyItem(t, assertSafeConfig(t, []byte(report.Config), port))
	if item["password"] != exampleAuth {
		t.Fatalf("unexpected password field: %v", item["password"])
	}
}

func assertRuntimeMode(t *testing.T, configDir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	rt := activeRuntimeDir(configDir)
	info, err := os.Stat(rt)
	if err != nil || info.Mode().Perm() != 0o700 {
		t.Fatal("dir mode")
	}
	for _, name := range []string{"config.yaml", "addr", "exe", "pid", "core.log", stateFileName} {
		fi, err := os.Stat(filepath.Join(rt, name))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v %v", name, fi, err)
		}
	}
}

func assertClean(t *testing.T, text string) {
	t.Helper()
	if strings.Contains(text, exampleAuth) && !strings.Contains(text, "password:") {
		t.Fatal("credential leaked")
	}
}

func assertSafeConfig(t *testing.T, body []byte, port int) map[string]any {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("unmarshal config: %v", err)
	}
	if doc["allow-lan"] != false || doc["bind-address"] != loopbackHost {
		t.Fatalf("unsafe bind settings: allow-lan=%v bind-address=%v", doc["allow-lan"], doc["bind-address"])
	}
	if doc["mixed-port"] != port {
		t.Fatalf("mixed-port=%v, want %d", doc["mixed-port"], port)
	}
	for _, forbidden := range []string{"external-controller", "external-ui", "secret", "port", "socks-port", "redir-port", "tproxy-port"} {
		if _, ok := doc[forbidden]; ok {
			t.Fatalf("forbidden key %s present", forbidden)
		}
	}
	return doc
}

func proxyItem(t *testing.T, doc map[string]any) map[string]any {
	t.Helper()
	list, ok := doc["proxies"].([]any)
	if !ok || len(list) == 0 {
		t.Fatal("missing proxies")
	}
	item, ok := list[0].(map[string]any)
	if !ok {
		t.Fatal("proxy item not map")
	}
	return item
}

type coreReport struct {
	Args   []string `json:"args"`
	Env    []string `json:"env"`
	Config string   `json:"config"`
}

func readReport(t *testing.T) coreReport {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(corePath), "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report coreReport
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func readVocabulary(t *testing.T) []byte {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	path := filepath.Join(filepath.Dir(file), "..", "pair", "protocol", "v1.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func withoutGOFLAGS(env []string) []string {
	out := make([]string, 0, len(env))
	for _, item := range env {
		if strings.HasPrefix(item, "GOFLAGS=") {
			continue
		}
		out = append(out, item)
	}
	return out
}

func colonPin(pin string) string {
	var parts []string
	for i := 0; i < len(pin); i += 2 {
		parts = append(parts, strings.ToUpper(pin[i:i+2]))
	}
	return strings.Join(parts, ":")
}

var _ = io.Discard

const coreProgram = `package main

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func main() {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(2)
	}
	dir := filepath.Dir(exe)
	bump(filepath.Join(dir, "runs"))
	configPath := flagValue("-f")
	config, _ := os.ReadFile(configPath)
	report := map[string]any{"args": os.Args, "env": os.Environ(), "config": string(config)}
	raw, _ := json.Marshal(report)
	_ = os.WriteFile(filepath.Join(dir, "report.json"), raw, 0o600)
	behavior, err := os.ReadFile(filepath.Join(dir, "behavior"))
	if err != nil {
		os.Exit(2)
	}
	switch strings.TrimSpace(string(behavior)) {
	case "exit":
		os.Exit(0)
	case "tun-fail":
		if tunEnabled(string(config)) {
			os.Exit(5)
		}
		listen(config)
	case "delay":
		time.Sleep(2 * time.Second)
		listen(config)
	case "listen":
		listen(config)
	default:
		os.Exit(2)
	}
}

func tunEnabled(body string) bool {
	inTUN := false
	for _, line := range strings.Split(body, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "tun:" {
			inTUN = true
			continue
		}
		if inTUN && line != "" && !strings.HasPrefix(line, " ") {
			break
		}
		if inTUN && strings.HasPrefix(trim, "enable:") {
			return strings.TrimSpace(strings.TrimPrefix(trim, "enable:")) == "true"
		}
	}
	return false
}

func listen(config []byte) {
	host, port, ok := mixedAddr(string(config))
	if !ok {
		os.Exit(3)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		os.Exit(4)
	}
	defer ln.Close()
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_ = conn.Close()
	}
}

func mixedAddr(body string) (string, int, bool) {
	var host string
	var port int
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, " ") {
			continue
		}
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "bind-address:") {
			host = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trim, "bind-address:")), "\"'")
		}
		if strings.HasPrefix(trim, "mixed-port:") {
			port, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(trim, "mixed-port:")))
		}
	}
	if host == "" || port < 1 {
		return "", 0, false
	}
	return host, port, true
}

func flagValue(name string) string {
	for i := 0; i < len(os.Args)-1; i++ {
		if os.Args[i] == name {
			return os.Args[i+1]
		}
	}
	return ""
}

func bump(path string) {
	n := 0
	if body, err := os.ReadFile(path); err == nil {
		n, _ = strconv.Atoi(strings.TrimSpace(string(body)))
	}
	_ = os.WriteFile(path, []byte(strconv.Itoa(n+1)), 0o600)
}
`
