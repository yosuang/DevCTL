package pair

import (
	"strings"
	"testing"
)

func TestRenderTerminalQR(t *testing.T) {
	url := "https://devctl.yosuang.dev/p#sc=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&k=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

	rendered, err := RenderTerminalQR(url)
	if err != nil {
		t.Fatalf("RenderTerminalQR: %v", err)
	}
	if strings.Contains(rendered, "\x1b[") {
		t.Fatal("rendered QR should not include ANSI escape sequences")
	}
	if !strings.ContainsAny(rendered, "▀▄█") {
		t.Fatal("QR missing half-block characters")
	}
	lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
	if len(lines) < 10 || len(lines) > 25 {
		t.Fatalf("unexpected compact QR row count: %d", len(lines))
	}
	if strings.Trim(lines[0], " ") != "" || strings.Trim(lines[len(lines)-1], " ") != "" {
		t.Fatal("expected space-only quiet-zone borders")
	}

	if _, err := RenderTerminalQR("   "); err == nil {
		t.Fatal("expected error for empty QR content")
	}
	if _, err := RenderTerminalQR(strings.Repeat("a", maxQRContentBytes+1)); err == nil {
		t.Fatal("expected error for oversized QR content")
	}
}
