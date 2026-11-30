package pair

import (
	"bytes"
	"errors"
	"strings"

	"github.com/mdp/qrterminal/v4"
)

const maxQRContentBytes = 2048

// RenderTerminalQR renders content as a compact UTF-8 half-block QR code using qrterminal.
// When ansi is true, it forces bright-white foreground on black background per line so
// qrterminal's inverse half-block modules stay high-contrast on both light and dark themes.
func RenderTerminalQR(content string, ansi bool) (string, error) {
	if strings.TrimSpace(content) == "" {
		return "", errors.New("qr content is empty")
	}
	if len(content) > maxQRContentBytes {
		return "", errors.New("qr content exceeds maximum length")
	}

	var raw bytes.Buffer
	qrterminal.GenerateWithConfig(content, qrterminal.Config{
		Level:          qrterminal.M,
		Writer:         &raw,
		HalfBlocks:     true,
		BlackChar:      qrterminal.BLACK_BLACK,
		WhiteChar:      qrterminal.WHITE_WHITE,
		BlackWhiteChar: qrterminal.BLACK_WHITE,
		WhiteBlackChar: qrterminal.WHITE_BLACK,
		QuietZone:      2,
	})
	rendered := raw.String()
	if !ansi {
		return rendered, nil
	}

	lines := strings.Split(strings.TrimSuffix(rendered, "\n"), "\n")
	var out strings.Builder
	for _, line := range lines {
		if line == "" {
			continue
		}
		out.WriteString("\x1b[97;40m")
		out.WriteString(line)
		out.WriteString("\x1b[0m\n")
	}
	return out.String(), nil
}
