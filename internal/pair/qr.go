package pair

import (
	"bytes"
	"errors"
	"strings"

	"github.com/mdp/qrterminal/v4"
)

const maxQRContentBytes = 2048

// RenderTerminalQR renders content as a compact UTF-8 half-block QR code without
// forced ANSI color escapes so terminal themes never invert or tint the quiet zone.
func RenderTerminalQR(content string) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", errors.New("qr content is empty")
	}
	if len(content) > maxQRContentBytes {
		return "", errors.New("qr content exceeds maximum length")
	}

	var raw bytes.Buffer
	qrterminal.GenerateWithConfig(content, qrterminal.Config{
		Level:          qrterminal.L,
		Writer:         &raw,
		HalfBlocks:     true,
		BlackChar:      "█",
		WhiteChar:      " ",
		BlackWhiteChar: "▀",
		WhiteBlackChar: "▄",
		QuietZone:      1,
	})
	return raw.String(), nil
}
