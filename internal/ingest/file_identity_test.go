package ingest

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

func TestComputeFileTailProofAndBirthTime(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.jsonl")
	content := []byte("line-1\nline-2\nline-3\n")
	if err := os.WriteFile(path, content, 0600); err != nil {
		t.Fatal(err)
	}
	proof, err := ComputeFileTailProof(path, int64(len(content)), 12)
	if err != nil {
		t.Fatal(err)
	}
	if proof.Size != int64(len(content)) || proof.TailBytes != 12 {
		t.Fatalf("unexpected tail proof: %+v", proof)
	}
	if proof.SHA256 != HashRotationBytes(content[len(content)-12:]) {
		t.Fatalf("tail digest mismatch: got %s", proof.SHA256)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, _ = FileBirthTime(f)
}

func TestReadBindingRotationArchiveValidatesBoundary(t *testing.T) {
	root := t.TempDir()
	currentDir := filepath.Join(root, "current")
	datedDir := filepath.Join(root, "2026-11-29")
	if err := os.MkdirAll(currentDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(datedDir, 0755); err != nil {
		t.Fatal(err)
	}
	sourcePath := filepath.Join(currentDir, "device_dhcp_binding.log")
	archivePath := filepath.Join(datedDir, "device_dhcp_binding.00:00:00-01:00:00.log.gz")

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	_, _ = gz.Write([]byte("#fields\tts\n1.0\n"))
	_ = gz.Close()
	if err := os.WriteFile(archivePath, buf.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	compressed, decoded, err := ReadBindingRotationArchive(sourcePath, archivePath)
	if err != nil {
		t.Fatal(err)
	}
	if len(compressed) == 0 || string(decoded) != "#fields\tts\n1.0\n" {
		t.Fatalf("unexpected decoded content: %q", string(decoded))
	}
	if _, _, err := ReadBindingRotationArchive(sourcePath, filepath.Join(currentDir, "device_dhcp_binding.1.log.gz")); err == nil {
		t.Fatalf("expected archive inside current/ to be rejected")
	}
}
