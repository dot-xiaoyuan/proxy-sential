package ingest

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// ReadBindingRotationArchive safely reads and validates a rotated Zeek DHCP
// binding archive within bounded compressed/decompressed limits and symlink checks.
func ReadBindingRotationArchive(sourcePath, archivePath string) ([]byte, []byte, error) {
	if !filepath.IsAbs(archivePath) || filepath.Clean(archivePath) != archivePath {
		return nil, nil, errors.New("invalid rotation archive reference")
	}
	logsDir := filepath.Dir(filepath.Dir(sourcePath))
	rel, err := filepath.Rel(logsDir, archivePath)
	if err != nil || strings.HasPrefix(rel, "..") || strings.Contains(rel, string(filepath.Separator)+".."+string(filepath.Separator)) || strings.HasPrefix(rel, "current"+string(filepath.Separator)) || !strings.HasPrefix(filepath.Base(rel), "device_dhcp_binding.") || !strings.HasSuffix(rel, ".log.gz") {
		return nil, nil, errors.New("rotation archive is outside dated Zeek logs")
	}
	realLogs, err := filepath.EvalSymlinks(logsDir)
	if err != nil {
		return nil, nil, err
	}
	realArchive, err := filepath.EvalSymlinks(archivePath)
	if err != nil {
		return nil, nil, err
	}
	realRel, err := filepath.Rel(realLogs, realArchive)
	if err != nil || strings.HasPrefix(realRel, "..") || strings.HasPrefix(realRel, "current"+string(filepath.Separator)) {
		return nil, nil, errors.New("rotation archive resolves outside dated Zeek logs")
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 64<<20 {
		return nil, nil, errors.New("rotation archive is not a bounded regular file")
	}
	compressed, err := io.ReadAll(io.LimitReader(f, (64<<20)+1))
	if err != nil || len(compressed) > 64<<20 {
		return nil, nil, errors.New("rotation archive exceeds compressed bound")
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, nil, err
	}
	decoded, err := io.ReadAll(io.LimitReader(gz, (256<<20)+1))
	closeErr := gz.Close()
	if err != nil || closeErr != nil || len(decoded) > 256<<20 {
		return nil, nil, errors.New("rotation archive failed bounded gzip validation")
	}
	current, err := os.Stat(archivePath)
	if err != nil || !os.SameFile(info, current) || current.Size() != info.Size() {
		return nil, nil, errors.New("rotation archive changed during audit")
	}
	if len(decoded) > 0 && decoded[len(decoded)-1] != '\n' {
		return nil, nil, errors.New("rotation archive has incomplete final record")
	}
	return compressed, decoded, nil
}

// HashRotationBytes returns the lowercase hex SHA-256 digest of raw bytes.
func HashRotationBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
