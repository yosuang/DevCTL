// Package update self-updates the devctl executable from the DevCTL R2 Artifact Gateway.
package update

import (
	"context"
	"devctl/internal/artifact"
	"devctl/internal/build"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Options configures a self-update check or execution.
type Options struct {
	Coordinator    string
	ConfigDir      string
	CurrentVersion string
	TargetVersion  string
	ExpectedSHA256 string
	ExecutablePath string
	GOOS           string
	GOARCH         string
	CheckOnly      bool
	Out            io.Writer
	HTTPClient     *http.Client
}

// Result describes the outcome of a self-update check or execution.
type Result struct {
	CurrentVersion string
	LatestVersion  string
	ExecutablePath string
	SHA256         string
	Updated        bool
	UpToDate       bool
}

// Run checks for a devctl release on the Artifact Gateway and optionally installs it.
func Run(ctx context.Context, opts Options) (*Result, error) {
	current := strings.TrimSpace(opts.CurrentVersion)
	if current == "" {
		current = build.Version
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := opts.GOARCH
	if goarch == "" {
		goarch = runtime.GOARCH
	}

	client, err := artifact.NewClient(opts.Coordinator, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	detail, err := client.Detail(ctx, "devctl")
	if err != nil {
		return nil, err
	}
	ver, err := artifact.SelectVersion(detail, opts.TargetVersion)
	if err != nil {
		return nil, err
	}

	res := &Result{
		CurrentVersion: current,
		LatestVersion:  ver.Version,
	}

	if isUpToDate(current, ver.Version, opts.TargetVersion != "") {
		res.UpToDate = true
		if opts.Out != nil {
			fmt.Fprintf(opts.Out, "devctl is up to date (%s)\n", current)
		}
		return res, nil
	}

	if opts.CheckOnly {
		if opts.Out != nil {
			fmt.Fprintf(opts.Out, "update available: %s -> %s\n", current, ver.Version)
		}
		return res, nil
	}

	matched, err := artifact.MatchFile(ver.Files, goos, goarch)
	if err != nil {
		return nil, err
	}

	wantSHA := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if wantSHA == "" {
		wantSHA = matched.SHA256
	}

	exePath := opts.ExecutablePath
	if exePath == "" {
		rawExe, err := os.Executable()
		if err != nil {
			return nil, err
		}
		resolved, err := filepath.EvalSymlinks(rawExe)
		if err != nil {
			exePath = rawExe
		} else {
			exePath = resolved
		}
	}

	tmpDir, err := os.MkdirTemp("", "devctl-update-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	var resumePath string
	if opts.ConfigDir != "" {
		resumePath, _ = artifact.ResumePartPath(filepath.Join(opts.ConfigDir, "cache", "downloads"), wantSHA)
	}
	archivePath := filepath.Join(tmpDir, filepath.Base(matched.Name))
	actualSHA, _, err := client.DownloadFile(ctx, matched.DownloadURL, archivePath, artifact.DownloadOptions{
		ExpectedSHA256: wantSHA,
		ExpectedSize:   matched.Size,
		ExpectedETag:   matched.ETag,
		ResumePath:     resumePath,
	})
	if err != nil {
		return nil, err
	}

	singleBin := "devctl"
	if goos == "windows" {
		singleBin = "devctl.exe"
	}
	extractDir := filepath.Join(tmpDir, "extracted")
	extracted, err := artifact.ExtractArchive(archivePath, extractDir, singleBin)
	if err != nil {
		return nil, err
	}
	binPath, err := artifact.FindBinary(extracted, "devctl", goos)
	if err != nil {
		return nil, err
	}
	if err := artifact.AtomicInstallFile(binPath, exePath, 0o755); err != nil {
		return nil, err
	}

	res.ExecutablePath = exePath
	res.SHA256 = actualSHA
	res.Updated = true

	if opts.Out != nil {
		fmt.Fprintf(opts.Out, "updated devctl %s -> %s (%s)\n", current, ver.Version, exePath)
		fmt.Fprintf(opts.Out, "sha256: %s (verified)\n", res.SHA256)
	}
	return res, nil
}

// CompareSemver compares two vMAJOR.MINOR.PATCH version strings.
// Returns (-1, true), (0, true), (1, true), or (0, false) if either is non-semver.
func CompareSemver(a, b string) (int, bool) {
	pa, okA := parseSemver(a)
	pb, okB := parseSemver(b)
	if !okA || !okB {
		return 0, false
	}
	for i := range 3 {
		if pa[i] < pb[i] {
			return -1, true
		}
		if pa[i] > pb[i] {
			return 1, true
		}
	}
	return 0, true
}

func parseSemver(v string) ([3]int, bool) {
	var out [3]int
	trimmed := strings.TrimPrefix(strings.TrimSpace(v), "v")
	if trimmed == "" {
		return out, false
	}
	if idx := strings.IndexAny(trimmed, "-+"); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	parts := strings.Split(trimmed, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i := range 3 {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return out, false
		}
		out[i] = n
	}
	return out, true
}

func isUpToDate(current, target string, pinned bool) bool {
	curNorm := strings.TrimPrefix(strings.TrimSpace(current), "v")
	tgtNorm := strings.TrimPrefix(strings.TrimSpace(target), "v")
	if curNorm != "" && curNorm == tgtNorm {
		return true
	}
	if pinned {
		return false
	}
	cmp, ok := CompareSemver(current, target)
	return ok && cmp >= 0
}
