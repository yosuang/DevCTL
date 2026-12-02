package cmd

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProxyCommandsLeaveRootLoggingHook(t *testing.T) {
	root, err := NewCmdRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"proxy", "start", "status", "stop"} {
		cmd := commandByName(root, name)
		if cmd == nil {
			t.Fatalf("missing %s", name)
		}
		if cmd.PersistentPreRun != nil || cmd.PersistentPreRunE != nil {
			t.Fatalf("%s replaced the root hook", name)
		}
	}
	if root.PersistentPreRunE == nil {
		t.Fatal("root hook")
	}
	if commandByName(root, "pair") != nil {
		t.Fatal("legacy pair command should be removed")
	}
	start := commandByName(root, "start")
	for _, flag := range []string{"direct", "tun", "no-tun", "port", "coordinator", "core"} {
		if start.Flags().Lookup(flag) == nil {
			t.Fatalf("missing start flag --%s", flag)
		}
	}
}

func TestProxyHelpAndConflictValidation(t *testing.T) {
	root, err := NewCmdRoot()
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--help"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Contains(text, "Pairing:") || !strings.Contains(text, "Tools:") || !strings.Contains(text, "Run the local proxy") {
		t.Fatalf("unexpected help output:\n%s", text)
	}

	out.Reset()
	root.SetArgs([]string{"proxy", "start", "--help"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	help := out.String()
	for _, flag := range []string{"--direct", "--tun", "--no-tun", "--port", "--coordinator", "--core"} {
		if !strings.Contains(help, flag) {
			t.Fatalf("start help missing %s:\n%s", flag, help)
		}
	}

	for _, args := range [][]string{
		{"proxy", "stop", "extra"},
		{"proxy", "status", "extra"},
		{"proxy", "start", "--no-tun", "--tun=require"},
	} {
		next, err := NewCmdRoot()
		if err != nil {
			t.Fatal(err)
		}
		next.SetOut(io.Discard)
		next.SetErr(io.Discard)
		next.SetArgs(args)
		if err := next.Execute(); err == nil {
			t.Fatalf("expected error for args %v", args)
		}
	}
}

func TestProxyRunUsesRootHookAndStopCleansRuntimeOnly(t *testing.T) {
	root, err := NewCmdRoot()
	if err != nil {
		t.Fatal(err)
	}
	prevDir := cfg.ConfigDir
	prevDebug := cfg.Debug
	dir := t.TempDir()
	cfg.ConfigDir = dir
	cfg.Debug = false
	t.Cleanup(func() {
		cfg.ConfigDir = prevDir
		cfg.Debug = prevDebug
	})

	mihomoDir := filepath.Join(dir, "persist", "mihomo")
	persistCfgDir := filepath.Join(mihomoDir, "config")
	if err := os.MkdirAll(persistCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	persistTmpl := filepath.Join(persistCfgDir, "config.template.yaml")
	if err := os.WriteFile(persistTmpl, []byte("mode: rule\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"proxy", "start", "--core", filepath.Join(dir, "missing-core")})
	err = root.Execute()
	if err == nil || !strings.Contains(err.Error(), "core_missing") {
		t.Fatalf("start %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "logs", "devctl.log")); err != nil {
		t.Fatal(err)
	}

	runtimeDir := filepath.Join(mihomoDir, "runtime")
	if err := os.MkdirAll(runtimeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "pid"), []byte("0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(runtimeDir, "config.yaml"), []byte("password: example-auth-not-a-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var statusBuf bytes.Buffer
	root.SetOut(&statusBuf)
	root.SetArgs([]string{"proxy", "status"})
	if err := root.Execute(); err != nil {
		t.Fatalf("status: %v", err)
	}
	if !strings.Contains(statusBuf.String(), "not running") {
		t.Fatalf("unexpected status: %s", statusBuf.String())
	}

	root.SetOut(io.Discard)
	root.SetArgs([]string{"proxy", "stop"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	if _, statErr := os.Stat(runtimeDir); !os.IsNotExist(statErr) {
		t.Fatal("runtime remains")
	}
	if _, statErr := os.Stat(persistTmpl); statErr != nil {
		t.Fatal("config.template.yaml should remain after stop")
	}
}
