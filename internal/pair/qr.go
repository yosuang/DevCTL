package pair

import (
	"strings"

	qrcode "github.com/skip2/go-qrcode"
)

// RenderTerminalQR renders content as a compact UTF-8 half-block QR code.
// When ansi is true, it forces black modules on a white background per line
// so scanners work reliably on both dark and light terminal themes.
func RenderTerminalQR(content string, ansi bool) (string, error) {
	qr, err := qrcode.New(content, qrcode.Medium)
	if err != nil {
		return "", err
	}
	qr.DisableBorder = true
	raw := qr.Bitmap()
	if len(raw) == 0 {
		return "", nil
	}

	const quiet = 2
	origH := len(raw)
	origW := len(raw[0])
	height := origH + quiet*2
	width := origW + quiet*2

	at := func(r, c int) bool {
		rr := r - quiet
		cc := c - quiet
		if rr < 0 || rr >= origH || cc < 0 || cc >= origW {
			return false
		}
		return raw[rr][cc]
	}

	var b strings.Builder
	for r := 0; r < height; r += 2 {
		if ansi {
			b.WriteString("\x1b[30;47m")
		}
		for c := 0; c < width; c++ {
			top := at(r, c)
			bottom := r+1 < height && at(r+1, c)
			switch {
			case top && bottom:
				b.WriteRune('█')
			case top && !bottom:
				b.WriteRune('▀')
			case !top && bottom:
				b.WriteRune('▄')
			default:
				b.WriteByte(' ')
			}
		}
		if ansi {
			b.WriteString("\x1b[0m")
		}
		b.WriteByte('\n')
	}
	return b.String(), nil
}
