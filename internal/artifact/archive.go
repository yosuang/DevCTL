package artifact

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// MaxExtractedFileBytes limits a single extracted archive entry to 256 MiB.
	MaxExtractedFileBytes int64 = 256 << 20
	// MaxExtractedTotalBytes limits total extracted bytes per archive to 512 MiB.
	MaxExtractedTotalBytes int64 = 512 << 20
)

// ExtractArchive safely extracts a .tar.gz, .tgz, .zip, or standalone .gz archive
// into destDir and returns the extracted regular file paths.
func ExtractArchive(archivePath, destDir, singleBinaryName string) ([]string, error) {
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return nil, err
	}
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return nil, err
	}
	lower := strings.ToLower(archivePath)
	switch {
	case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
		return extractTarGz(archivePath, absDest)
	case strings.HasSuffix(lower, ".zip"):
		return extractZip(archivePath, absDest)
	case strings.HasSuffix(lower, ".gz"):
		return extractGzip(archivePath, absDest, singleBinaryName)
	default:
		return nil, fmt.Errorf("unsupported archive format %q", filepath.Base(archivePath))
	}
}

func extractGzip(archivePath, absDest, singleBinaryName string) ([]string, error) {
	if singleBinaryName == "" || strings.ContainsAny(singleBinaryName, `/\`) || strings.Contains(singleBinaryName, "..") {
		return nil, errors.New("invalid target binary name for gzip archive")
	}
	in, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer in.Close()

	gz, err := gzip.NewReader(in)
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	target, err := safeJoin(absDest, singleBinaryName)
	if err != nil {
		return nil, err
	}
	if _, err := copyBounded(gz, target, 0o755, MaxExtractedFileBytes); err != nil {
		return nil, err
	}
	return []string{target}, nil
}

func extractTarGz(archivePath, absDest string) ([]string, error) {
	in, err := os.Open(archivePath)
	if err != nil {
		return nil, err
	}
	defer in.Close()

	gz, err := gzip.NewReader(in)
	if err != nil {
		return nil, err
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var files []string
	var total int64

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		target, err := safeJoin(absDest, hdr.Name)
		if err != nil {
			return nil, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, err
			}
		case tar.TypeReg:
			if hdr.Size < 0 || hdr.Size > MaxExtractedFileBytes {
				return nil, fmt.Errorf("archive entry %q exceeds size limit", hdr.Name)
			}
			total += hdr.Size
			if total > MaxExtractedTotalBytes {
				return nil, errors.New("archive total extracted size exceeds limit")
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return nil, err
			}
			mode := os.FileMode(hdr.Mode) & 0o777
			if mode == 0 {
				mode = 0o644
			}
			n, err := copyBounded(tr, target, mode, MaxExtractedFileBytes)
			if err != nil {
				return nil, err
			}
			if n != hdr.Size {
				return nil, fmt.Errorf("truncated archive entry %q", hdr.Name)
			}
			files = append(files, target)
		case tar.TypeXHeader, tar.TypeXGlobalHeader, tar.TypeGNULongName, tar.TypeGNULongLink:
			continue
		default:
			return nil, fmt.Errorf("unsupported archive entry type %d for %q", hdr.Typeflag, hdr.Name)
		}
	}
	return files, nil
}

func extractZip(archivePath, absDest string) ([]string, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return nil, err
	}
	defer zr.Close()

	var files []string
	var total int64

	for _, entry := range zr.File {
		target, err := safeJoin(absDest, entry.Name)
		if err != nil {
			return nil, err
		}
		if entry.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("symlinks are not permitted in archive: %q", entry.Name)
		}
		if entry.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return nil, err
			}
			continue
		}
		if entry.UncompressedSize64 > uint64(MaxExtractedFileBytes) {
			return nil, fmt.Errorf("archive entry %q exceeds size limit", entry.Name)
		}
		total += int64(entry.UncompressedSize64)
		if total > MaxExtractedTotalBytes {
			return nil, errors.New("archive total extracted size exceeds limit")
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return nil, err
		}
		rc, err := entry.Open()
		if err != nil {
			return nil, err
		}
		mode := entry.Mode() & 0o777
		if mode == 0 {
			mode = 0o644
		}
		_, copyErr := copyBounded(rc, target, mode, MaxExtractedFileBytes)
		closeErr := rc.Close()
		if copyErr != nil {
			return nil, copyErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		files = append(files, target)
	}
	return files, nil
}

func safeJoin(absDest, entryName string) (string, error) {
	if entryName == "" || strings.ContainsRune(entryName, '\x00') || strings.Contains(entryName, `\`) {
		return "", fmt.Errorf("unsafe archive path %q", entryName)
	}
	if strings.HasPrefix(entryName, "/") {
		return "", fmt.Errorf("absolute archive path %q", entryName)
	}
	cleaned := filepath.Clean(filepath.FromSlash(entryName))
	if cleaned == "." {
		return absDest, nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("path traversal in archive entry %q", entryName)
	}
	target := filepath.Join(absDest, cleaned)
	rel, err := filepath.Rel(absDest, target)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return "", fmt.Errorf("archive entry escapes destination: %q", entryName)
	}
	if !strings.HasPrefix(target, absDest+string(os.PathSeparator)) {
		return "", fmt.Errorf("archive entry outside destination: %q", entryName)
	}
	return target, nil
}

func copyBounded(r io.Reader, dest string, mode os.FileMode, maxBytes int64) (int64, error) {
	out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return 0, err
	}
	n, copyErr := io.Copy(out, io.LimitReader(r, maxBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dest)
		return 0, copyErr
	}
	if closeErr != nil {
		_ = os.Remove(dest)
		return 0, closeErr
	}
	if n > maxBytes {
		_ = os.Remove(dest)
		return 0, fmt.Errorf("extracted file %q exceeds %d bytes", filepath.Base(dest), maxBytes)
	}
	return n, nil
}

// FindBinary locates the target executable among extractedFiles.
func FindBinary(extractedFiles []string, baseName, goos string) (string, error) {
	if goos == "" {
		goos = runtime.GOOS
	}
	wantExact := baseName
	if goos == "windows" {
		wantExact = baseName + ".exe"
	}

	bestPath := ""
	bestDepth := 1 << 30

	for _, path := range extractedFiles {
		base := filepath.Base(path)
		if matchName(base, wantExact, goos) {
			depth := strings.Count(path, string(os.PathSeparator))
			if bestPath == "" || depth < bestDepth {
				bestPath = path
				bestDepth = depth
			}
		}
	}
	if bestPath != "" {
		return bestPath, nil
	}

	lowerPrefix := strings.ToLower(baseName)
	for _, path := range extractedFiles {
		base := filepath.Base(path)
		lowerBase := strings.ToLower(base)
		if !strings.HasPrefix(lowerBase, lowerPrefix) {
			continue
		}
		if goos == "windows" {
			if !strings.HasSuffix(lowerBase, ".exe") {
				continue
			}
		} else if strings.Contains(lowerBase, ".") {
			continue
		}
		depth := strings.Count(path, string(os.PathSeparator))
		if bestPath == "" || depth < bestDepth {
			bestPath = path
			bestDepth = depth
		}
	}
	if bestPath == "" {
		return "", fmt.Errorf("executable %q not found in archive", wantExact)
	}
	return bestPath, nil
}

func matchName(got, want, goos string) bool {
	if goos == "windows" {
		return strings.EqualFold(got, want)
	}
	return got == want
}

// AtomicInstallFile copies srcPath to a temporary file in destPath's directory,
// fsyncs it, sets permissions, and atomically replaces destPath.
func AtomicInstallFile(srcPath, destPath string, mode os.FileMode) error {
	dir := filepath.Dir(destPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	tmp, err := os.CreateTemp(dir, filepath.Base(destPath)+".partial-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		if runtime.GOOS == "windows" {
			oldPath := destPath + ".old"
			_ = os.Remove(oldPath)
			if renameOldErr := os.Rename(destPath, oldPath); renameOldErr == nil {
				if retryErr := os.Rename(tmpPath, destPath); retryErr == nil {
					cleanup = false
					_ = os.Remove(oldPath)
					return nil
				}
				_ = os.Rename(oldPath, destPath)
			}
		}
		return err
	}
	cleanup = false
	return nil
}
