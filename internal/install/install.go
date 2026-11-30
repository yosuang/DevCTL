// Package install downloads, verifies, and installs managed tool binaries
// from the DevCTL R2 Artifact Gateway.
package install

import (
	"context"
	"crypto/sha256"
	"devctl/internal/artifact"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Options configures a tool installation from the Artifact Gateway.
type Options struct {
	Coordinator    string
	ConfigDir      string
	Tool           string
	Version        string
	ExpectedSHA256 string
	GOOS           string
	GOARCH         string
	Out            io.Writer
	HTTPClient     *http.Client
}

// Result describes a completed tool installation.
type Result struct {
	Tool     string
	Version  string
	Path     string
	FileName string
	SHA256   string
}

// Run downloads, verifies, extracts, and installs mihomo or pi into <ConfigDir>/apps/<tool>.
func Run(ctx context.Context, opts Options) (*Result, error) {
	tool := strings.ToLower(strings.TrimSpace(opts.Tool))
	if tool != "mihomo" && tool != "pi" {
		return nil, fmt.Errorf("unsupported tool %q (supported: mihomo, pi)", opts.Tool)
	}
	if opts.ConfigDir == "" {
		return nil, errors.New("config directory is required")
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
	detail, err := client.Detail(ctx, tool)
	if err != nil {
		return nil, err
	}
	if detail.ArtifactType() != artifact.TypeApp {
		return nil, fmt.Errorf("artifact %q has type %q, expected %q", tool, detail.ArtifactType(), artifact.TypeApp)
	}
	ver, err := artifact.SelectVersion(detail, opts.Version)
	if err != nil {
		return nil, err
	}
	matched, err := artifact.MatchFile(ver.Files, goos, goarch)
	if err != nil {
		return nil, err
	}

	wantSHA := strings.ToLower(strings.TrimSpace(opts.ExpectedSHA256))
	if wantSHA == "" {
		wantSHA = matched.SHA256
	}

	tmpDir, err := os.MkdirTemp("", "devctl-install-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	resumePath, _ := artifact.ResumePartPath(filepath.Join(opts.ConfigDir, "cache", "downloads"), wantSHA)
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

	extractDir := filepath.Join(tmpDir, "extracted")
	singleBin := executableName(tool, goos)
	extracted, err := artifact.ExtractArchive(archivePath, extractDir, singleBin)
	if err != nil {
		return nil, err
	}

	binPath, err := artifact.FindBinary(extracted, tool, goos)
	if err != nil {
		return nil, err
	}

	installedBin, err := placeInstalled(extracted, extractDir, binPath, opts.ConfigDir, tool, goos)
	if err != nil {
		return nil, err
	}

	res := &Result{
		Tool:     tool,
		Version:  ver.Version,
		Path:     installedBin,
		FileName: matched.Name,
		SHA256:   actualSHA,
	}
	writeSummary(opts.Out, res)
	return res, nil
}

// EnsureApp returns the installed app binary path under <ConfigDir>/apps/<tool>,
// installing it from the Artifact Gateway if missing or not executable.
func EnsureApp(ctx context.Context, opts Options) (string, error) {
	tool := strings.ToLower(strings.TrimSpace(opts.Tool))
	if tool == "" {
		return "", errors.New("tool name is required")
	}
	if opts.ConfigDir == "" {
		return "", errors.New("config directory is required")
	}
	goos := opts.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	destBin := appBinaryPath(opts.ConfigDir, tool, goos)
	if isInstalledApp(destBin, goos) {
		return destBin, nil
	}
	res, err := Run(ctx, opts)
	if err != nil {
		return "", err
	}
	return res.Path, nil
}

func isInstalledApp(path, goos string) bool {
	info, err := os.Stat(path)
	if err != nil || info.IsDir() || !info.Mode().IsRegular() {
		return false
	}
	if goos == "windows" {
		return true
	}
	return info.Mode().Perm()&0o111 != 0
}

// DataOptions configures downloading a data artifact's loose files into DestDir.
type DataOptions struct {
	Coordinator string
	ConfigDir   string
	Artifact    string
	Version     string
	DestDir     string
	Out         io.Writer
	HTTPClient  *http.Client
}

// DataResult describes completed data artifact file downloads.
type DataResult struct {
	Artifact string
	Version  string
	DestDir  string
	Files    []string
}

// DownloadData verifies and installs all loose files from a type="data" artifact into DestDir.
func DownloadData(ctx context.Context, opts DataOptions) (*DataResult, error) {
	name := strings.TrimSpace(opts.Artifact)
	if name == "" {
		return nil, errors.New("artifact name is required")
	}
	destDir := strings.TrimSpace(opts.DestDir)
	if destDir == "" {
		return nil, errors.New("destination directory is required")
	}

	client, err := artifact.NewClient(opts.Coordinator, opts.HTTPClient)
	if err != nil {
		return nil, err
	}
	detail, err := client.Detail(ctx, name)
	if err != nil {
		return nil, err
	}
	if detail.ArtifactType() != artifact.TypeData {
		return nil, fmt.Errorf("artifact %q has type %q, expected %q", name, detail.ArtifactType(), artifact.TypeData)
	}
	ver, err := artifact.SelectVersion(detail, opts.Version)
	if err != nil {
		return nil, err
	}
	if len(ver.Files) == 0 {
		return nil, fmt.Errorf("artifact %q version %q has no files", name, ver.Version)
	}
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}

	tmpDir, err := os.MkdirTemp("", "devctl-data-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmpDir)

	var cacheDir string
	if opts.ConfigDir != "" {
		cacheDir = filepath.Join(opts.ConfigDir, "cache", "downloads")
	}

	installed := make([]string, 0, len(ver.Files))
	for _, f := range ver.Files {
		fileName := f.Name
		if fileName == "" || fileName == "." || fileName == ".." ||
			strings.ContainsAny(fileName, `/\`) || strings.Contains(fileName, "..") ||
			strings.ContainsRune(fileName, '\x00') {
			return nil, fmt.Errorf("unsafe artifact file name %q", fileName)
		}
		if !artifact.IsValidSHA256(f.SHA256) {
			return nil, fmt.Errorf("artifact file %q missing valid sha256", fileName)
		}
		wantSHA := strings.ToLower(strings.TrimSpace(f.SHA256))
		destPath := filepath.Join(destDir, fileName)
		if fileMatchesSHA256(destPath, wantSHA) {
			installed = append(installed, destPath)
			continue
		}

		var resumePath string
		if cacheDir != "" {
			resumePath, _ = artifact.ResumePartPath(cacheDir, wantSHA)
		}
		tmpFile := filepath.Join(tmpDir, fileName)
		if _, _, err := client.DownloadFile(ctx, f.DownloadURL, tmpFile, artifact.DownloadOptions{
			ExpectedSHA256: wantSHA,
			ExpectedSize:   f.Size,
			ExpectedETag:   f.ETag,
			ResumePath:     resumePath,
		}); err != nil {
			return nil, err
		}
		if err := artifact.AtomicInstallFile(tmpFile, destPath, 0o644); err != nil {
			return nil, err
		}
		installed = append(installed, destPath)
	}

	if opts.Out != nil {
		fmt.Fprintf(opts.Out, "installed %s %s -> %s (%d files)\n", name, ver.Version, destDir, len(installed))
	}
	return &DataResult{
		Artifact: name,
		Version:  ver.Version,
		DestDir:  destDir,
		Files:    installed,
	}, nil
}

func fileMatchesSHA256(path, wantHex string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == wantHex
}

func executableName(tool, goos string) string {
	if goos == "windows" {
		return tool + ".exe"
	}
	return tool
}

func appDir(configDir, tool string) string {
	return filepath.Join(configDir, "apps", tool)
}

func appBinaryPath(configDir, tool, goos string) string {
	return filepath.Join(appDir(configDir, tool), executableName(tool, goos))
}

func placeInstalled(extracted []string, extractDir, binPath, configDir, tool, goos string) (string, error) {
	runtimeCount := 0
	for _, p := range extracted {
		if !isDocFile(p) {
			runtimeCount++
		}
	}
	targetAppDir := appDir(configDir, tool)
	if runtimeCount <= 1 {
		destBin := appBinaryPath(configDir, tool, goos)
		if err := artifact.AtomicInstallFile(binPath, destBin, 0o755); err != nil {
			return "", err
		}
		return destBin, nil
	}

	copyRoot := stripCommonTopDir(extractDir, extracted)
	relBin, err := filepath.Rel(copyRoot, binPath)
	if err != nil {
		return "", err
	}
	if relBin == "." || strings.HasPrefix(relBin, "..") {
		return "", fmt.Errorf("binary %q escapes bundle root", binPath)
	}

	appsRoot := filepath.Join(configDir, "apps")
	if err := os.MkdirAll(appsRoot, 0o755); err != nil {
		return "", err
	}
	stageDir, err := os.MkdirTemp(appsRoot, "."+tool+".tmp-*")
	if err != nil {
		return "", err
	}
	cleanupStage := true
	defer func() {
		if cleanupStage {
			_ = os.RemoveAll(stageDir)
		}
	}()

	for _, src := range extracted {
		rel, err := filepath.Rel(copyRoot, src)
		if err != nil {
			return "", err
		}
		info, err := os.Stat(src)
		if err != nil {
			return "", err
		}
		mode := info.Mode() & 0o777
		if rel == relBin {
			mode = 0o755
		}
		dst := filepath.Join(stageDir, rel)
		if err := artifact.AtomicInstallFile(src, dst, mode); err != nil {
			return "", err
		}
	}

	if err := swapAppDir(stageDir, targetAppDir); err != nil {
		return "", err
	}
	cleanupStage = false
	return filepath.Join(targetAppDir, relBin), nil
}

func stripCommonTopDir(extractDir string, extracted []string) string {
	if len(extracted) == 0 {
		return extractDir
	}
	commonTop := ""
	for _, p := range extracted {
		rel, err := filepath.Rel(extractDir, p)
		if err != nil {
			return extractDir
		}
		parts := strings.Split(filepath.ToSlash(rel), "/")
		if len(parts) < 2 || parts[0] == "" || parts[0] == "." || parts[0] == ".." {
			return extractDir
		}
		if commonTop == "" {
			commonTop = parts[0]
		} else if parts[0] != commonTop {
			return extractDir
		}
	}
	if commonTop == "" {
		return extractDir
	}
	return filepath.Join(extractDir, commonTop)
}

func swapAppDir(stageDir, targetAppDir string) error {
	_, statErr := os.Stat(targetAppDir)
	if errors.Is(statErr, os.ErrNotExist) {
		return os.Rename(stageDir, targetAppDir)
	}
	if statErr != nil {
		return statErr
	}
	backupDir := stageDir + ".old"
	_ = os.RemoveAll(backupDir)
	if err := os.Rename(targetAppDir, backupDir); err != nil {
		return err
	}
	if err := os.Rename(stageDir, targetAppDir); err != nil {
		_ = os.Rename(backupDir, targetAppDir)
		return err
	}
	_ = os.RemoveAll(backupDir)
	return nil
}

func isDocFile(path string) bool {
	lower := strings.ToLower(filepath.Base(path))
	return strings.HasPrefix(lower, "readme") ||
		strings.HasPrefix(lower, "license") ||
		strings.HasPrefix(lower, "notice") ||
		strings.HasPrefix(lower, "changelog") ||
		strings.HasSuffix(lower, ".md") ||
		strings.HasSuffix(lower, ".txt")
}

func writeSummary(out io.Writer, res *Result) {
	if out == nil {
		return
	}
	fmt.Fprintf(out, "installed %s %s -> %s\n", res.Tool, res.Version, res.Path)
	fmt.Fprintf(out, "sha256: %s (verified)\n", res.SHA256)
}
