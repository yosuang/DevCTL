package cmd

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
)

func TestToolCommandsLeaveRootLoggingHookAndFlags(t *testing.T) {
	root, err := NewCmdRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"install", "update"} {
		cmd := commandByName(root, name)
		if cmd == nil {
			t.Fatalf("missing %s", name)
		}
		if cmd.PersistentPreRun != nil || cmd.PersistentPreRunE != nil {
			t.Fatalf("%s replaced the root hook", name)
		}
	}
	inst := commandByName(root, "install")
	if inst.Flags().Lookup("coordinator") == nil || inst.Flags().Lookup("version") == nil || inst.Flags().Lookup("sha256") == nil {
		t.Fatal("install flags missing")
	}
	upd := commandByName(root, "update")
	if upd.Flags().Lookup("coordinator") == nil || upd.Flags().Lookup("check") == nil || upd.Flags().Lookup("version") == nil {
		t.Fatal("update flags missing")
	}

	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs([]string{"--help"})
	if err := root.Execute(); err != nil {
		t.Fatal(err)
	}
	help := out.String()
	if !strings.Contains(help, "Tools:") || !strings.Contains(help, "install") || !strings.Contains(help, "update") {
		t.Fatalf("help missing Tools commands: %s", help)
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

	root.SetOut(io.Discard)
	root.SetErr(io.Discard)
	root.SetArgs([]string{"install", "unknown-tool"})
	if err := root.Execute(); err == nil || !strings.Contains(err.Error(), "unsupported tool") {
		t.Fatalf("expected unsupported tool error, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "logs", "devctl.log")); statErr != nil {
		t.Fatal("root logging did not run")
	}
}

func commandByName(root *cobra.Command, name string) *cobra.Command {
	if root.Name() == name {
		return root
	}
	for _, child := range root.Commands() {
		if found := commandByName(child, name); found != nil {
			return found
		}
	}
	return nil
}
