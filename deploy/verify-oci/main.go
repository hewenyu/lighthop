package main

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
)

type ociPlatform struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
}

type ociDescriptor struct {
	MediaType string       `json:"mediaType"`
	Digest    string       `json:"digest"`
	Size      int64        `json:"size"`
	Platform  *ociPlatform `json:"platform,omitempty"`
}

type ociIndex struct {
	Manifests []ociDescriptor `json:"manifests"`
}

type ociManifest struct {
	Config ociDescriptor   `json:"config"`
	Layers []ociDescriptor `json:"layers"`
}

type ociImageConfig struct {
	OS           string `json:"os"`
	Architecture string `json:"architecture"`
	Config       struct {
		User       string   `json:"User"`
		Entrypoint []string `json:"Entrypoint"`
	} `json:"config"`
}

type fileEntry struct {
	typeflag byte
	mode     int64
	uid      int
	gid      int
	size     int64
}

var forbiddenSuffixes = []string{
	".json",
	".db",
	".sqlite",
	".sqlite3",
	".wal",
	".shm",
	".key",
	".pem",
	".p12",
	".pfx",
	".env",
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: verify-oci <oci-dir> <expected-arch>")
		os.Exit(2)
	}
	if err := verifyOCILayout(os.Args[1], os.Args[2]); err != nil {
		fmt.Fprintf(os.Stderr, "verify-oci: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("verify-oci: ok (%s, linux/%s)\n", os.Args[1], os.Args[2])
}

func blobPath(dir, digest string) (string, error) {
	algo, hexSum, ok := strings.Cut(digest, ":")
	if !ok || algo != "sha256" || len(hexSum) != 64 {
		return "", fmt.Errorf("unsupported digest %q", digest)
	}
	return filepath.Join(dir, "blobs", algo, hexSum), nil
}

func readJSONBlob(dir, digest string, dst any) error {
	p, err := blobPath(dir, digest)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

func resolveImageManifest(dir string, desc ociDescriptor, expectedArch string, depth int) (ociManifest, error) {
	if depth > 4 {
		return ociManifest{}, errors.New("OCI manifest index nesting exceeded")
	}
	if desc.Platform != nil && desc.Platform.Architecture != "" && desc.Platform.Architecture != expectedArch {
		return ociManifest{}, fmt.Errorf("descriptor %s targets %s/%s, want linux/%s", desc.Digest, desc.Platform.OS, desc.Platform.Architecture, expectedArch)
	}
	if strings.Contains(desc.MediaType, "index") || strings.Contains(desc.MediaType, "manifest.list") {
		var nested ociIndex
		if err := readJSONBlob(dir, desc.Digest, &nested); err != nil {
			return ociManifest{}, fmt.Errorf("read nested index %s: %w", desc.Digest, err)
		}
		for _, child := range nested.Manifests {
			manifest, err := resolveImageManifest(dir, child, expectedArch, depth+1)
			if err == nil {
				return manifest, nil
			}
		}
		return ociManifest{}, fmt.Errorf("no image manifest matching linux/%s found under index %s", expectedArch, desc.Digest)
	}
	var manifest ociManifest
	if err := readJSONBlob(dir, desc.Digest, &manifest); err != nil {
		return ociManifest{}, fmt.Errorf("read manifest %s: %w", desc.Digest, err)
	}
	if manifest.Config.Digest == "" {
		return ociManifest{}, fmt.Errorf("manifest %s has empty config digest", desc.Digest)
	}
	return manifest, nil
}

func cleanTarPath(raw string) string {
	cleaned := path.Clean("/" + strings.TrimPrefix(raw, "./"))
	cleaned = strings.TrimPrefix(cleaned, "/")
	if cleaned == "." {
		return ""
	}
	return cleaned
}

func applyLayer(dir string, layer ociDescriptor, entries map[string]fileEntry) error {
	p, err := blobPath(dir, layer.Digest)
	if err != nil {
		return err
	}
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()

	var reader io.Reader = f
	var header [2]byte
	n, err := io.ReadFull(f, header[:])
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if n == 2 && header[0] == 0x1f && header[1] == 0x8b {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return fmt.Errorf("open gzip layer %s: %w", layer.Digest, err)
		}
		defer gz.Close()
		reader = gz
	}

	tr := tar.NewReader(reader)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar layer %s: %w", layer.Digest, err)
		}
		clean := cleanTarPath(hdr.Name)
		if clean == "" {
			continue
		}
		base := path.Base(clean)
		parent := path.Dir(clean)
		if parent == "." {
			parent = ""
		}
		if base == ".wh..wh..opq" {
			prefix := parent + "/"
			for existing := range entries {
				if parent == "" || strings.HasPrefix(existing, prefix) {
					delete(entries, existing)
				}
			}
			continue
		}
		if strings.HasPrefix(base, ".wh.") {
			target := strings.TrimPrefix(base, ".wh.")
			if parent != "" {
				target = parent + "/" + target
			}
			delete(entries, target)
			prefix := target + "/"
			for existing := range entries {
				if strings.HasPrefix(existing, prefix) {
					delete(entries, existing)
				}
			}
			continue
		}
		entries[clean] = fileEntry{
			typeflag: hdr.Typeflag,
			mode:     hdr.Mode & 0o7777,
			uid:      hdr.Uid,
			gid:      hdr.Gid,
			size:     hdr.Size,
		}
	}
	return nil
}

func isAllowedSystemPath(p string) bool {
	return strings.HasPrefix(p, "usr/share/") || strings.HasPrefix(p, "etc/ssl/certs/")
}

func verifyOCILayout(dir, expectedArch string) error {
	indexData, err := os.ReadFile(filepath.Join(dir, "index.json"))
	if err != nil {
		return fmt.Errorf("read index.json: %w", err)
	}
	var idx ociIndex
	if err := json.Unmarshal(indexData, &idx); err != nil {
		return fmt.Errorf("parse index.json: %w", err)
	}
	if len(idx.Manifests) == 0 {
		return errors.New("index.json contains no manifests")
	}

	var manifest ociManifest
	var resolveErr error
	for _, desc := range idx.Manifests {
		manifest, resolveErr = resolveImageManifest(dir, desc, expectedArch, 0)
		if resolveErr == nil {
			break
		}
	}
	if resolveErr != nil {
		return resolveErr
	}

	var imgCfg ociImageConfig
	if err := readJSONBlob(dir, manifest.Config.Digest, &imgCfg); err != nil {
		return fmt.Errorf("read image config: %w", err)
	}
	if imgCfg.OS != "linux" {
		return fmt.Errorf("image os = %q, want \"linux\"", imgCfg.OS)
	}
	if imgCfg.Architecture != expectedArch {
		return fmt.Errorf("image architecture = %q, want %q", imgCfg.Architecture, expectedArch)
	}
	if imgCfg.Config.User != "65532:65532" {
		return fmt.Errorf("image user = %q, want \"65532:65532\"", imgCfg.Config.User)
	}
	wantEntrypoint := []string{"/usr/local/bin/lighthop-entrypoint"}
	if !reflect.DeepEqual(imgCfg.Config.Entrypoint, wantEntrypoint) {
		return fmt.Errorf("image entrypoint = %v, want %v", imgCfg.Config.Entrypoint, wantEntrypoint)
	}

	entries := make(map[string]fileEntry)
	for _, layer := range manifest.Layers {
		if err := applyLayer(dir, layer, entries); err != nil {
			return err
		}
	}

	requiredFiles := []string{
		"usr/local/bin/lighthop-entrypoint",
		"usr/local/bin/lighthop-server",
		"usr/local/bin/lighthop-relay",
		"etc/ssl/certs/ca-certificates.crt",
	}
	for _, req := range requiredFiles {
		entry, ok := entries[req]
		if !ok {
			return fmt.Errorf("required file %q missing from image", req)
		}
		if entry.typeflag == tar.TypeReg || entry.typeflag == tar.TypeRegA {
			if entry.size <= 0 {
				return fmt.Errorf("required file %q is empty", req)
			}
		} else if entry.typeflag != tar.TypeSymlink || !strings.HasPrefix(req, "etc/ssl/certs/") {
			return fmt.Errorf("required file %q has unexpected tar type %q", req, entry.typeflag)
		}
	}

	requiredDirs := []struct {
		path string
		mode int64
		uid  int
		gid  int
	}{
		{path: "var/lib/lighthop", mode: 0o700, uid: 65532, gid: 65532},
		{path: "etc/lighthop", mode: 0o755, uid: 0, gid: 0},
	}
	for _, want := range requiredDirs {
		entry, ok := entries[want.path]
		if !ok {
			return fmt.Errorf("required directory %q missing from image", want.path)
		}
		if entry.typeflag != tar.TypeDir {
			return fmt.Errorf("%q is not a directory", want.path)
		}
		if entry.mode != want.mode {
			return fmt.Errorf("directory %q mode = %04o, want %04o", want.path, entry.mode, want.mode)
		}
		if entry.uid != want.uid || entry.gid != want.gid {
			return fmt.Errorf("directory %q owner = %d:%d, want %d:%d", want.path, entry.uid, entry.gid, want.uid, want.gid)
		}
	}
	if _, ok := entries["run/lighthop"]; ok {
		return errors.New(`obsolete directory "run/lighthop" must not be present in image`)
	}

	for p, entry := range entries {
		if entry.typeflag == tar.TypeDir || isAllowedSystemPath(p) {
			continue
		}
		lower := strings.ToLower(p)
		base := path.Base(lower)
		if base == ".env" || strings.HasPrefix(base, ".env.") {
			return fmt.Errorf("forbidden env file baked into image: %q", p)
		}
		for _, suffix := range forbiddenSuffixes {
			if strings.HasSuffix(lower, suffix) {
				return fmt.Errorf("forbidden config/secret/database file baked into image: %q", p)
			}
		}
	}
	return nil
}
