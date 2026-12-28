package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type syntheticEntry struct {
	name     string
	typeflag byte
	mode     int64
	uid      int
	gid      int
	body     []byte
}

func writeBlob(t *testing.T, dir string, data []byte) string {
	t.Helper()
	sum := sha256.Sum256(data)
	hexSum := hex.EncodeToString(sum[:])
	p := filepath.Join(dir, "blobs", "sha256", hexSum)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatalf("mkdir blob dir: %v", err)
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write blob: %v", err)
	}
	return "sha256:" + hexSum
}

func buildSyntheticOCI(t *testing.T, arch, user string, entries []syntheticEntry) string {
	t.Helper()
	dir := t.TempDir()

	var layerBuf bytes.Buffer
	gz := gzip.NewWriter(&layerBuf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: e.typeflag,
			Mode:     e.mode,
			Uid:      e.uid,
			Gid:      e.gid,
			Size:     int64(len(e.body)),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatalf("tar header %s: %v", e.name, err)
		}
		if len(e.body) > 0 {
			if _, err := tw.Write(e.body); err != nil {
				t.Fatalf("tar body %s: %v", e.name, err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	layerDigest := writeBlob(t, dir, layerBuf.Bytes())

	cfg := ociImageConfig{
		OS:           "linux",
		Architecture: arch,
	}
	cfg.Config.User = user
	cfg.Config.Entrypoint = []string{"/usr/local/bin/lighthop-entrypoint"}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		t.Fatalf("marshal config: %v", err)
	}
	cfgDigest := writeBlob(t, dir, cfgBytes)

	manifest := ociManifest{
		Config: ociDescriptor{
			MediaType: "application/vnd.oci.image.config.v1+json",
			Digest:    cfgDigest,
			Size:      int64(len(cfgBytes)),
		},
		Layers: []ociDescriptor{{
			MediaType: "application/vnd.oci.image.layer.v1.tar+gzip",
			Digest:    layerDigest,
			Size:      int64(layerBuf.Len()),
		}},
	}
	manifestBytes, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	manifestDigest := writeBlob(t, dir, manifestBytes)

	idx := ociIndex{
		Manifests: []ociDescriptor{{
			MediaType: "application/vnd.oci.image.manifest.v1+json",
			Digest:    manifestDigest,
			Size:      int64(len(manifestBytes)),
		}},
	}
	idxBytes, err := json.Marshal(idx)
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), idxBytes, 0o600); err != nil {
		t.Fatalf("write index.json: %v", err)
	}
	return dir
}

func validEntries() []syntheticEntry {
	return []syntheticEntry{
		{name: "usr/local/bin/lighthop-entrypoint", typeflag: tar.TypeReg, mode: 0o755, body: []byte("ep")},
		{name: "usr/local/bin/lighthop-server", typeflag: tar.TypeReg, mode: 0o755, body: []byte("srv")},
		{name: "usr/local/bin/lighthop-relay", typeflag: tar.TypeReg, mode: 0o755, body: []byte("rly")},
		{name: "etc/ssl/certs/ca-certificates.crt", typeflag: tar.TypeReg, mode: 0o644, body: []byte("ca")},
		{name: "var/lib/lighthop", typeflag: tar.TypeDir, mode: 0o700, uid: 65532, gid: 65532},
		{name: "etc/lighthop", typeflag: tar.TypeDir, mode: 0o755, uid: 0, gid: 0},
	}
}

func TestVerifyOCILayoutValid(t *testing.T) {
	dir := buildSyntheticOCI(t, "arm64", "65532:65532", validEntries())
	if err := verifyOCILayout(dir, "arm64"); err != nil {
		t.Fatalf("verifyOCILayout valid failed: %v", err)
	}
}

func TestVerifyOCILayoutRejectsViolations(t *testing.T) {
	t.Run("root user", func(t *testing.T) {
		dir := buildSyntheticOCI(t, "amd64", "0:0", validEntries())
		if err := verifyOCILayout(dir, "amd64"); err == nil || !strings.Contains(err.Error(), "user") {
			t.Fatalf("err = %v, want user error", err)
		}
	})

	t.Run("wrong arch", func(t *testing.T) {
		dir := buildSyntheticOCI(t, "amd64", "65532:65532", validEntries())
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "architecture") {
			t.Fatalf("err = %v, want architecture error", err)
		}
	})

	t.Run("missing relay binary", func(t *testing.T) {
		entries := validEntries()
		filtered := make([]syntheticEntry, 0, len(entries)-1)
		for _, e := range entries {
			if e.name != "usr/local/bin/lighthop-relay" {
				filtered = append(filtered, e)
			}
		}
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", filtered)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "lighthop-relay") {
			t.Fatalf("err = %v, want missing relay error", err)
		}
	})

	t.Run("baked config json", func(t *testing.T) {
		entries := append(validEntries(), syntheticEntry{
			name: "etc/lighthop/server.json", typeflag: tar.TypeReg, mode: 0o600, body: []byte("{}"),
		})
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", entries)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("err = %v, want forbidden file error", err)
		}
	})

	t.Run("baked sqlite db", func(t *testing.T) {
		entries := append(validEntries(), syntheticEntry{
			name: "var/lib/lighthop/server.db", typeflag: tar.TypeReg, mode: 0o600, body: []byte("sqlite"),
		})
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", entries)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("err = %v, want forbidden file error", err)
		}
	})

	t.Run("baked private key", func(t *testing.T) {
		entries := append(validEntries(), syntheticEntry{
			name: "etc/lighthop/privkey.key", typeflag: tar.TypeReg, mode: 0o600, body: []byte("key"),
		})
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", entries)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "forbidden") {
			t.Fatalf("err = %v, want forbidden file error", err)
		}
	})

	t.Run("wide data dir mode", func(t *testing.T) {
		entries := validEntries()
		for i := range entries {
			if entries[i].name == "var/lib/lighthop" {
				entries[i].mode = 0o755
			}
		}
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", entries)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "0700") {
			t.Fatalf("err = %v, want 0700 mode error", err)
		}
	})

	t.Run("missing etc/lighthop", func(t *testing.T) {
		entries := validEntries()
		filtered := make([]syntheticEntry, 0, len(entries)-1)
		for _, e := range entries {
			if e.name != "etc/lighthop" {
				filtered = append(filtered, e)
			}
		}
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", filtered)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "etc/lighthop") {
			t.Fatalf("err = %v, want missing etc/lighthop error", err)
		}
	})

	t.Run("non-root etc/lighthop owner", func(t *testing.T) {
		entries := validEntries()
		for i := range entries {
			if entries[i].name == "etc/lighthop" {
				entries[i].uid = 65532
				entries[i].gid = 65532
			}
		}
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", entries)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "0:0") {
			t.Fatalf("err = %v, want 0:0 owner error", err)
		}
	})

	t.Run("wide etc/lighthop mode", func(t *testing.T) {
		entries := validEntries()
		for i := range entries {
			if entries[i].name == "etc/lighthop" {
				entries[i].mode = 0o775
			}
		}
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", entries)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "0755") {
			t.Fatalf("err = %v, want 0755 mode error", err)
		}
	})

	t.Run("obsolete run/lighthop present", func(t *testing.T) {
		entries := append(validEntries(), syntheticEntry{
			name: "run/lighthop", typeflag: tar.TypeDir, mode: 0o700, uid: 65532, gid: 65532,
		})
		dir := buildSyntheticOCI(t, "arm64", "65532:65532", entries)
		if err := verifyOCILayout(dir, "arm64"); err == nil || !strings.Contains(err.Error(), "run/lighthop") {
			t.Fatalf("err = %v, want obsolete run/lighthop error", err)
		}
	})
}

func TestVerifyOCIMultiArchIndexSelection(t *testing.T) {
	amdDir := buildSyntheticOCI(t, "amd64", "65532:65532", validEntries())
	armDir := buildSyntheticOCI(t, "arm64", "65532:65532", validEntries())

	readIndex := func(d string) ociDescriptor {
		data, err := os.ReadFile(filepath.Join(d, "index.json"))
		if err != nil {
			t.Fatalf("read index: %v", err)
		}
		var idx ociIndex
		if err := json.Unmarshal(data, &idx); err != nil {
			t.Fatalf("unmarshal index: %v", err)
		}
		return idx.Manifests[0]
	}
	copyBlobs := func(src, dst string) {
		entries, err := filepath.Glob(filepath.Join(src, "blobs", "sha256", "*"))
		if err != nil {
			t.Fatalf("glob blobs: %v", err)
		}
		for _, p := range entries {
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatalf("read blob: %v", err)
			}
			dstPath := filepath.Join(dst, "blobs", "sha256", filepath.Base(p))
			if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
				t.Fatalf("mkdir blob: %v", err)
			}
			if err := os.WriteFile(dstPath, data, 0o600); err != nil {
				t.Fatalf("write blob: %v", err)
			}
		}
	}

	dir := t.TempDir()
	copyBlobs(amdDir, dir)
	copyBlobs(armDir, dir)
	amdDesc := readIndex(amdDir)
	amdDesc.Platform = &ociPlatform{OS: "linux", Architecture: "amd64"}
	armDesc := readIndex(armDir)
	armDesc.Platform = &ociPlatform{OS: "linux", Architecture: "arm64"}
	idxBytes, err := json.Marshal(ociIndex{Manifests: []ociDescriptor{amdDesc, armDesc}})
	if err != nil {
		t.Fatalf("marshal multi-arch index: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.json"), idxBytes, 0o600); err != nil {
		t.Fatalf("write index: %v", err)
	}

	if err := verifyOCILayout(dir, "arm64"); err != nil {
		t.Fatalf("expected arm64 selection to succeed, got: %v", err)
	}
	if err := verifyOCILayout(dir, "riscv64"); err == nil {
		t.Fatal("expected missing arch riscv64 to fail")
	}
}
