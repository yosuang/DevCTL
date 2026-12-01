// Command icon generates the DevCTL icon SVG assets from a single source.
//
// icon.svg is the transparent full-color control joystick used in README.md
// and as the coordinator header/card brand mark and browser favicon. app.svg is
// the opaque rounded dark-tile variant.
//
// Run from anywhere inside the repository:
//
//	go run ./build/icon
package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
)

const view = 1024

type pt struct {
	x, y float64
}

func lerpPt(a, b pt, t float64) pt {
	return pt{a.x + (b.x-a.x)*t, a.y + (b.y-a.y)*t}
}

// taperedConsolePaths computes a tangent-continuous 3/4 perspective rounded
// trapezoidal top deck, an extruded lower chassis skirt meeting the deck at its
// exact leftmost/rightmost curve extrema, and the front bevel ridge path.
func taperedConsolePaths(backX1, backX2, frontX1, frontX2, backY, frontY, skirtH, backFillet, frontFillet float64) (deckPath, skirtPath, frontLipPath string) {
	tl := pt{backX1, backY}
	tr := pt{backX2, backY}
	br := pt{frontX2, frontY}
	bl := pt{frontX1, frontY}

	dxR, dyR := br.x-tr.x, br.y-tr.y
	lenR := math.Hypot(dxR, dyR)
	uxR, uyR := dxR/lenR, dyR/lenR

	dxL, dyL := tl.x-bl.x, tl.y-bl.y
	lenL := math.Hypot(dxL, dyL)
	uxL, uyL := dxL/lenL, dyL/lenL

	tlIn := pt{tl.x - backFillet*uxL, tl.y - backFillet*uyL}
	tlOut := pt{tl.x + backFillet, tl.y}

	trIn := pt{tr.x - backFillet, tr.y}
	trOut := pt{tr.x + backFillet*uxR, tr.y + backFillet*uyR}

	brIn := pt{br.x - frontFillet*uxR, br.y - frontFillet*uyR}
	brOut := pt{br.x - frontFillet, br.y}

	blIn := pt{bl.x + frontFillet, bl.y}
	blOut := pt{bl.x + frontFillet*uxL, bl.y + frontFillet*uyL}

	tR := uxR / (uxR + 1.0)
	qR1 := lerpPt(brIn, br, tR)
	qR2 := lerpPt(br, brOut, tR)
	extR := lerpPt(qR1, qR2, tR)

	tL := 1.0 / (1.0 + uxL)
	qL1 := lerpPt(blIn, bl, tL)
	qL2 := lerpPt(bl, blOut, tL)
	extL := lerpPt(qL1, qL2, tL)

	deckPath = fmt.Sprintf(
		"M%.1f %.1fL%.1f %.1fQ%.1f %.1f %.1f %.1fL%.1f %.1fQ%.1f %.1f %.1f %.1fL%.1f %.1fQ%.1f %.1f %.1f %.1fL%.1f %.1fQ%.1f %.1f %.1f %.1fZ",
		tlOut.x, tlOut.y,
		trIn.x, trIn.y, tr.x, tr.y, trOut.x, trOut.y,
		brIn.x, brIn.y, br.x, br.y, brOut.x, brOut.y,
		blIn.x, blIn.y, bl.x, bl.y, blOut.x, blOut.y,
		tlIn.x, tlIn.y, tl.x, tl.y, tlOut.x, tlOut.y,
	)

	skirtPath = fmt.Sprintf(
		"M%.1f %.1fV%.1fQ%.1f %.1f %.1f %.1fL%.1f %.1fQ%.1f %.1f %.1f %.1fV%.1fZ",
		extL.x, extL.y, extL.y+skirtH,
		qL1.x, qL1.y+skirtH, blIn.x, blIn.y+skirtH,
		brOut.x, brOut.y+skirtH,
		qR2.x, qR2.y+skirtH, extR.x, extR.y+skirtH,
		extR.y,
	)

	frontLipPath = fmt.Sprintf(
		"M%.1f %.1fQ%.1f %.1f %.1f %.1fL%.1f %.1fQ%.1f %.1f %.1f %.1f",
		extL.x, extL.y,
		qL1.x, qL1.y, blIn.x, blIn.y,
		brOut.x, brOut.y,
		qR2.x, qR2.y, extR.x, extR.y,
	)

	return deckPath, skirtPath, frontLipPath
}

func joystickShaftAndBall(baseX, baseY, topX, topY, ballX, ballY, shaftW, ballR float64) (defs, shapes string) {
	dx, dy := topX-baseX, topY-baseY
	l := math.Hypot(dx, dy)
	nx, ny := dy/l, -dx/l
	midX, midY := (baseX+topX)/2, (baseY+topY)/2
	halfW := shaftW / 2
	gx1, gy1 := midX-nx*halfW, midY-ny*halfW
	gx2, gy2 := midX+nx*halfW, midY+ny*halfW

	hlX := ballX - ballR*0.33
	hlY := ballY - ballR*0.36
	specX := ballX - ballR*0.32
	specY := ballY - ballR*0.37

	defs = fmt.Sprintf(`  <linearGradient id="shaft" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" gradientUnits="userSpaceOnUse">
    <stop offset="0%%" stop-color="#94A3B8"/>
    <stop offset="32%%" stop-color="#F8FAFC"/>
    <stop offset="68%%" stop-color="#CBD5E1"/>
    <stop offset="100%%" stop-color="#475569"/>
  </linearGradient>
  <linearGradient id="neck" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" gradientUnits="userSpaceOnUse">
    <stop offset="0%%" stop-color="#000000" stop-opacity="0"/>
    <stop offset="45%%" stop-color="#000000" stop-opacity="0.18"/>
    <stop offset="100%%" stop-color="#000000" stop-opacity="0.58"/>
  </linearGradient>
  <radialGradient id="ball" cx="%.1f" cy="%.1f" r="%.1f" gradientUnits="userSpaceOnUse">
    <stop offset="0%%" stop-color="#FFA375"/>
    <stop offset="46%%" stop-color="#F94B27"/>
    <stop offset="100%%" stop-color="#B91C1C"/>
  </radialGradient>`,
		gx1, gy1, gx2, gy2,
		baseX, baseY, topX, topY,
		hlX, hlY, ballR*1.38,
	)

	shapes = fmt.Sprintf(`<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="url(#shaft)" stroke-width="%.1f" stroke-linecap="round"/>
<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="url(#neck)" stroke-width="%.1f" stroke-linecap="round"/>
<circle cx="%.1f" cy="%.1f" r="%.1f" fill="url(#ball)"/>
<ellipse cx="%.1f" cy="%.1f" rx="%.1f" ry="%.1f" transform="rotate(-28 %.1f %.1f)" fill="#FFFFFF" fill-opacity="0.46"/>`,
		baseX, baseY, topX, topY, shaftW,
		baseX, baseY, topX, topY, shaftW,
		ballX, ballY, ballR,
		specX, specY, ballR*0.32, ballR*0.19, specX, specY,
	)

	return defs, shapes
}

func tactileButton(cx, cy, rx, ry, h float64, topLight, topDark, skirtColor string) (defs, shapes string) {
	defs = fmt.Sprintf(`  <linearGradient id="btn" x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" gradientUnits="userSpaceOnUse">
    <stop offset="0%%" stop-color="%s"/>
    <stop offset="100%%" stop-color="%s"/>
  </linearGradient>`,
		cx-rx*0.3, cy-h-ry, cx+rx*0.3, cy-h+ry, topLight, topDark,
	)

	shapes = fmt.Sprintf(`<ellipse cx="%.1f" cy="%.1f" rx="%.1f" ry="%.1f" fill="#090D16"/>
<path d="M%.1f %.1fV%.1fA%.1f %.1f 0 0 0 %.1f %.1fV%.1fZ" fill="%s"/>
<ellipse cx="%.1f" cy="%.1f" rx="%.1f" ry="%.1f" fill="url(#btn)"/>
<ellipse cx="%.1f" cy="%.1f" rx="%.1f" ry="%.1f" fill="#FFFFFF" fill-opacity="0.28"/>`,
		cx, cy+2, rx+10, ry+5,
		cx-rx, cy-h, cy, rx, ry, cx+rx, cy, cy-h, skirtColor,
		cx, cy-h, rx, ry,
		cx-rx*0.18, cy-h-ry*0.28, rx*0.42, ry*0.22,
	)

	return defs, shapes
}

func silverDeckParts() (defs, shapes string) {
	deck, skirt, lip := taperedConsolePaths(212, 812, 116, 908, 548, 768, 116, 56, 68)
	bDefs, bShapes := tactileButton(732, 660, 66, 30, 18, "#60A5FA", "#1D4ED8", "#1E3A8A")
	stickDefs, stickShapes := joystickShaftAndBall(436, 656, 504, 332, 512, 290, 72, 188)

	defs = fmt.Sprintf(`<defs>
  <linearGradient id="skirt" x1="512" y1="730" x2="512" y2="884" gradientUnits="userSpaceOnUse">
    <stop offset="0%%" stop-color="#334155"/>
    <stop offset="100%%" stop-color="#1E293B"/>
  </linearGradient>
  <linearGradient id="deck" x1="220" y1="548" x2="800" y2="768" gradientUnits="userSpaceOnUse">
    <stop offset="0%%" stop-color="#F8FAFC"/>
    <stop offset="55%%" stop-color="#E2E8F0"/>
    <stop offset="100%%" stop-color="#CBD5E1"/>
  </linearGradient>
  <linearGradient id="collar" x1="320" y1="608" x2="552" y2="704" gradientUnits="userSpaceOnUse">
    <stop offset="0%%" stop-color="#334155"/>
    <stop offset="100%%" stop-color="#64748B"/>
  </linearGradient>
%s
%s
</defs>`, bDefs, stickDefs)

	shapes = fmt.Sprintf(`<path d="%s" fill="url(#skirt)"/>
<path d="%s" fill="url(#deck)" stroke="#94A3B8" stroke-opacity="0.48" stroke-width="5"/>
<path d="%s" fill="none" stroke="#FFFFFF" stroke-opacity="0.9" stroke-width="7" stroke-linecap="round"/>
<ellipse cx="436" cy="656" rx="144" ry="48" fill="url(#collar)"/>
<ellipse cx="436" cy="656" rx="106" ry="34" fill="#0F172A"/>
<circle cx="220" cy="822" r="22" fill="#22C55E" fill-opacity="0.22"/>
<circle cx="220" cy="822" r="13" fill="#22C55E"/>
%s
%s`, skirt, deck, lip, bShapes, stickShapes)

	return defs, shapes
}

func iconSVG() []byte {
	defs, shapes := silverDeckParts()
	return []byte(fmt.Sprintf(
		"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 %d %d\">\n%s\n%s\n</svg>\n",
		view, view, defs, shapes,
	))
}

func appSVG() []byte {
	defs, shapes := silverDeckParts()
	return []byte(fmt.Sprintf(
		"<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 %d %d\">\n"+
			"%s\n"+
			"<rect width=\"%d\" height=\"%d\" rx=\"192\" fill=\"#0d1117\"/>\n"+
			"<g transform=\"translate(512 512) scale(0.84) translate(-512 -512)\">\n"+
			"%s\n"+
			"</g>\n"+
			"</svg>\n",
		view, view, defs, view, view, shapes,
	))
}

func moduleRoot() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		info, statErr := os.Stat(filepath.Join(dir, "go.mod"))
		if statErr == nil && !info.IsDir() {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("go.mod not found from %s", dir)
		}
		dir = parent
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, err)
	os.Exit(1)
}

func main() {
	root, err := moduleRoot()
	if err != nil {
		fail(err)
	}
	icon := iconSVG()
	app := appSVG()
	outputs := []struct {
		path string
		body []byte
	}{
		{filepath.Join(root, "build", "icon", "icon.svg"), icon},
		{filepath.Join(root, "build", "icon", "app.svg"), app},
		{filepath.Join(root, "coordinator", "public", "icon.svg"), icon},
		{filepath.Join(root, "coordinator", "public", "favicon.svg"), icon},
	}
	for _, output := range outputs {
		if err = os.MkdirAll(filepath.Dir(output.path), 0o755); err != nil {
			fail(err)
		}
		if err = os.WriteFile(output.path, output.body, 0o644); err != nil {
			fail(err)
		}
		rel, relErr := filepath.Rel(root, output.path)
		if relErr != nil {
			fail(relErr)
		}
		fmt.Println(rel)
	}
}
