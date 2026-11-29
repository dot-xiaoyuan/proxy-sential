package ingest

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"strings"
)

// StreamFileTailProof captures the bounded tail digest of a rotated file so
// stream ingestion can verify cursor continuity across rotations without
// keeping file-level plumbing solely inside cmd/proxy-sentinel.
type StreamFileTailProof struct {
	Path      string `json:"path"`
	Size      int64  `json:"size"`
	TailBytes int64  `json:"tail_bytes"`
	SHA256    string `json:"sha256"`
}

func ComputeFileTailProof(path string, offset int64, tailWindow int64) (StreamFileTailProof, error) {
	if tailWindow <= 0 {
		tailWindow = 4096
	}
	f, err := os.Open(strings.TrimSpace(path))
	if err != nil {
		return StreamFileTailProof{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return StreamFileTailProof{}, err
	}
	size := info.Size()
	if offset < 0 || offset > size {
		offset = size
	}
	start := offset - tailWindow
	if start < 0 {
		start = 0
	}
	length := offset - start
	hasher := sha256.New()
	if length > 0 {
		if _, err := f.Seek(start, io.SeekStart); err != nil {
			return StreamFileTailProof{}, err
		}
		if _, err := io.CopyN(hasher, f, length); err != nil && err != io.EOF {
			return StreamFileTailProof{}, err
		}
	}
	return StreamFileTailProof{
		Path:      path,
		Size:      size,
		TailBytes: length,
		SHA256:    hex.EncodeToString(hasher.Sum(nil)),
	}, nil
}
