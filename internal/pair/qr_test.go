package pair

import (
	"strings"
	"testing"
)

func TestRenderTerminalQR(t *testing.T) {
	url := "https://devctl.yujian.dev/p#sc=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&k=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

	plain, err := RenderTerminalQR(url, false)
	if err != nil {
		t.Fatalf("RenderTerminalQR plain: %v", err)
	}
	if strings.Contains(plain, "\x1b[") {
		t.Fatal("plain QR should not include ANSI escape sequences")
	}
	if !strings.ContainsAny(plain, "▀▄█") {
		t.Fatal("QR missing half-block characters")
	}
	lines := strings.Split(strings.TrimSuffix(plain, "\n"), "\n")
	if len(lines) < 10 || len(lines) > 35 {
		t.Fatalf("unexpected compact QR row count: %d", len(lines))
	}

	ansi, err := RenderTerminalQR(url, true)
	if err != nil {
		t.Fatalf("RenderTerminalQR ansi: %v", err)
	}
	if !strings.Contains(ansi, "\x1b[97;40m") || !strings.Contains(ansi, "\x1b[0m") {
		t.Fatal("ansi QR missing explicit color escapes")
	}

	if _, err := RenderTerminalQR("   ", false); err == nil {
		t.Fatal("expected error for empty QR content")
	}
	if _, err := RenderTerminalQR(strings.Repeat("a", maxQRContentBytes+1), false); err == nil {
		t.Fatal("expected error for oversized QR content")
	}
}
