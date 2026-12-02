// Package proxy manages the local Mihomo proxy lifecycle, config sanitization,
// template merging, adaptive TUN mode, and loopback isolation.
package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"

	"golang.org/x/term"

	"devctl/internal/config"
	"devctl/internal/install"
	"devctl/internal/pair"
)

const (
	loopbackHost         = "127.0.0.1"
	mihomoArtifact       = "mihomo"
	mihomoConfigArtifact = "mihomo-cfg"
	maxDirectInputBytes  = 256 * 1024
)

// TUNMode selects how TUN interface creation behaves during Start.
type TUNMode string

const (
	TUNAuto    TUNMode = "auto"
	TUNRequire TUNMode = "require"
	TUNOff     TUNMode = "off"
)

// StartOptions configures `devctl proxy start`.
type StartOptions struct {
	Coordinator string
	ConfigDir   string
	CorePath    string
	Port        int
	TUN         TUNMode
	Direct      bool
	In          io.Reader
	Out         io.Writer
	HTTPClient  *http.Client
	AcquireFunc func(context.Context, pair.AcquireOptions) ([]byte, error)
}

var (
	tunPrivilegeCheck = hasTUNPrivilege

	errNotListening = errors.New("loopback port did not accept a connection")
	errInterrupted  = errors.New("interrupted")
	errProcessMatch = errors.New("core process did not match")
	errDidNotExit   = errors.New("core did not exit")
)

type codeError struct {
	code string
	text string
}

func (e *codeError) Error() string {
	return e.code + ": " + e.text
}

func local(code, text string) error {
	return &codeError{code: code, text: text}
}

// Start prepares Mihomo binary + persistent config/template (downloading apps or
// mihomo-cfg data or running interactive QR acquire as needed) and starts the
// background proxy process with loopback safety and adaptive TUN.
func Start(ctx context.Context, opts StartOptions) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	defaults := config.Init()
	configDir := opts.ConfigDir
	if configDir == "" {
		configDir = defaults.ConfigDir
	}
	coord := opts.Coordinator
	if coord == "" {
		coord = defaults.Coordinator
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	in := opts.In
	if in == nil {
		in = os.Stdin
	}
	tunMode := opts.TUN
	if tunMode == "" {
		tunMode = TUNAuto
	}
	switch tunMode {
	case TUNAuto, TUNRequire, TUNOff:
	default:
		return fmt.Errorf("invalid --tun mode %q (expected auto or require)", tunMode)
	}

	exe, err := resolveCoreExecutable(ctx, opts.CorePath, coord, configDir, out, opts.HTTPClient)
	if err != nil {
		return err
	}

	rtDir := activeRuntimeDir(configDir)
	if st, adopted, aErr := adoptState(rtDir, exe); adopted {
		if aErr != nil {
			return aErr
		}
		writeStartSummary(out, st.Port, st.TUN, false, exe)
		return nil
	}

	mihomoCfgDir := mihomoConfigDir(configDir)
	persistedYAML, err := loadOrCreatePersistedConfig(ctx, mihomoCfgDir, coord, configDir, opts.Direct, in, out, opts.HTTPClient, opts.AcquireFunc)
	if err != nil {
		return err
	}
	defer zero(persistedYAML)

	hasPriv := tunPrivilegeCheck(exe)
	var wantTUN bool
	var fallbackHint bool
	switch tunMode {
	case TUNOff:
		wantTUN = false
	case TUNRequire:
		if !hasPriv {
			return fmt.Errorf("TUN mode requires elevated privileges.\n%s", tunEscalationHint(exe))
		}
		wantTUN = true
	case TUNAuto:
		wantTUN = hasPriv
		if !hasPriv {
			fallbackHint = true
		}
	}

	port, err := findAvailableMixedPort(opts.Port)
	if err != nil {
		return err
	}

	sigCtx, stopSig := signal.NotifyContext(ctx, os.Interrupt)
	defer stopSig()

	runtimeYAML, err := PrepareRuntimeConfig(persistedYAML, port, wantTUN)
	if err != nil {
		return err
	}
	defer zero(runtimeYAML)

	err = launch(sigCtx, rtDir, mihomoCfgDir, exe, port, wantTUN, runtimeYAML)
	if err != nil {
		if !processAliveIn(rtDir) {
			_ = removeRuntime(configDir, rtDir)
		}
		if wantTUN && tunMode == TUNAuto && !errors.Is(err, errInterrupted) && sigCtx.Err() == nil {
			// Fallback to mixed-port only if runtime TUN initialization failed in auto mode.
			port, pErr := findAvailableMixedPort(opts.Port)
			if pErr != nil {
				return err
			}
			fallbackYAML, fErr := PrepareRuntimeConfig(persistedYAML, port, false)
			if fErr != nil {
				return err
			}
			defer zero(fallbackYAML)
			if lErr := launch(sigCtx, rtDir, mihomoCfgDir, exe, port, false, fallbackYAML); lErr == nil {
				writeStartSummary(out, port, false, true, exe)
				return nil
			}
			if !processAliveIn(rtDir) {
				_ = removeRuntime(configDir, rtDir)
			}
		}
		return err
	}

	writeStartSummary(out, port, wantTUN, fallbackHint, exe)
	return nil
}

// Status inspects the active runtime directory and prints PID, listening address,
// TUN state, and shell proxy export commands.
func Status(_ context.Context, configDir string, out io.Writer) error {
	if configDir == "" {
		configDir = config.Init().ConfigDir
	}
	if out == nil {
		out = os.Stdout
	}
	rtDir := activeRuntimeDir(configDir)
	pid, hasPID := readPID(filepath.Join(rtDir, "pid"))
	if !hasPID {
		_, err := io.WriteString(out, "Proxy is not running.\n")
		return err
	}
	alive, image := inspect(pid)
	want, wantErr := readText(filepath.Join(rtDir, "exe"))
	if !alive || wantErr != nil || !imageMatch(image, want) {
		_, err := io.WriteString(out, "Proxy is not running (stale state detected).\n")
		return err
	}
	addr, port, hasAddr := readLoopback(filepath.Join(rtDir, "addr"))
	st, hasState := readRuntimeState(rtDir)
	if !hasAddr && hasState {
		port = st.Port
		addr = net.JoinHostPort(loopbackHost, strconv.Itoa(port))
		hasAddr = port > 0
	}
	tunLabel := "disabled"
	if hasState && st.TUN {
		tunLabel = "enabled"
	}
	_, _ = fmt.Fprintf(out, "Proxy is running (pid %d)\n", pid)
	if hasAddr {
		_, _ = fmt.Fprintf(out, "  listen: %s (accepting=%v)\n", addr, portAccepts(addr))
	}
	_, _ = fmt.Fprintf(out, "  tun:    %s\n", tunLabel)
	if hasAddr {
		writeExportEnv(out, port)
	}
	return nil
}

// Stop terminates the running Mihomo core and removes ephemeral runtime files
// while keeping the persisted configuration and rule files under <ConfigDir>/persist/mihomo/config.
func Stop(ctx context.Context, configDir string, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if configDir == "" {
		configDir = config.Init().ConfigDir
	}
	if out == nil {
		out = os.Stdout
	}
	rtDir := activeRuntimeDir(configDir)
	if _, err := os.Stat(rtDir); err == nil {
		if err := stopOne(ctx, configDir, rtDir); err != nil {
			return err
		}
		_, err := io.WriteString(out, "stopped\n")
		return err
	}
	_, err := io.WriteString(out, "Proxy is not running.\n")
	return err
}

func resolveCoreExecutable(ctx context.Context, corePath, coord, configDir string, out io.Writer, httpClient *http.Client) (string, error) {
	if corePath != "" {
		return executable(corePath)
	}
	appPath, err := install.EnsureApp(ctx, install.Options{
		Coordinator: coord,
		ConfigDir:   configDir,
		Tool:        mihomoArtifact,
		Out:         out,
		HTTPClient:  httpClient,
	})
	if err != nil {
		return "", err
	}
	return executable(appPath)
}

func loadOrCreatePersistedConfig(
	ctx context.Context,
	mihomoCfgDir, coord, configDir string,
	direct bool,
	in io.Reader,
	out io.Writer,
	httpClient *http.Client,
	acquireFn func(context.Context, pair.AcquireOptions) ([]byte, error),
) ([]byte, error) {
	persistedCfgPath := filepath.Join(mihomoCfgDir, "config.yaml")
	if !direct {
		if body, err := os.ReadFile(persistedCfgPath); err == nil && len(body) > 0 {
			return body, nil
		}
	}

	if err := prepareDir(mihomoCfgDir); err != nil {
		return nil, err
	}
	templatePath := filepath.Join(mihomoCfgDir, "config.template.yaml")
	if info, err := os.Stat(templatePath); err != nil || info.IsDir() {
		if _, dlErr := install.DownloadData(ctx, install.DataOptions{
			Coordinator: coord,
			ConfigDir:   configDir,
			Artifact:    mihomoConfigArtifact,
			DestDir:     mihomoCfgDir,
			Out:         out,
			HTTPClient:  httpClient,
		}); dlErr != nil {
			return nil, fmt.Errorf("download %s: %w", mihomoConfigArtifact, dlErr)
		}
	}
	templateYAML, err := os.ReadFile(templatePath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", templatePath, err)
	}

	var rawInput []byte
	if direct {
		rawInput, err = readDirectInput(in, out)
	} else {
		if acquireFn == nil {
			acquireFn = pair.Acquire
		}
		rawInput, err = acquireFn(ctx, pair.AcquireOptions{
			Coordinator: coord,
			Out:         out,
			HTTPClient:  httpClient,
		})
	}
	if err != nil {
		return nil, err
	}
	defer zero(rawInput)

	nodes, err := ParseNodeInput(rawInput)
	if err != nil {
		return nil, err
	}
	merged, err := MergeTemplate(templateYAML, nodes)
	if err != nil {
		return nil, err
	}
	if err := writePrivate(persistedCfgPath, merged); err != nil {
		zero(merged)
		return nil, err
	}
	return merged, nil
}

func readDirectInput(in io.Reader, out io.Writer) ([]byte, error) {
	if f, ok := in.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		_, _ = io.WriteString(out, "Paste proxy URI(s) or Mihomo YAML, then press Ctrl-D (EOF):\n")
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxDirectInputBytes+1))
	if err != nil {
		return nil, local("uri_invalid", "failed to read proxy input")
	}
	if len(raw) > maxDirectInputBytes {
		zero(raw)
		return nil, local("uri_invalid", "proxy input exceeds maximum size")
	}
	return raw, nil
}

func writeStartSummary(out io.Writer, port int, tunEnabled, tunFallback bool, exe string) {
	addr := net.JoinHostPort(loopbackHost, strconv.Itoa(port))
	tunState := "disabled"
	if tunEnabled {
		tunState = "enabled"
	}
	_, _ = fmt.Fprintf(out, "listening %s (tun=%s)\n", addr, tunState)
	if tunFallback {
		_, _ = fmt.Fprintf(out, "Note: TUN mode disabled due to missing privileges.\n%s\n", tunEscalationHint(exe))
	}
	writeExportEnv(out, port)
}

func writeExportEnv(out io.Writer, port int) {
	_, _ = fmt.Fprintf(
		out,
		"export http_proxy=http://127.0.0.1:%d https_proxy=http://127.0.0.1:%d all_proxy=socks5://127.0.0.1:%d\n",
		port, port, port,
	)
}

func zero(b []byte) {
	clear(b)
	runtime.KeepAlive(b)
}
