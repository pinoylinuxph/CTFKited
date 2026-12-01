package forensic

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestArchiveIdentificationAndExtraction(t *testing.T) {
	zipData := makeZIP(t, map[string]string{"dir/": "", "dir/flag.txt": "CTF{bounded}\n"})
	meta, err := IdentifyArchiveBytes(context.Background(), zipData, "", DefaultArchiveLimits())
	if err != nil || meta.Format != ArchiveZIP || len(meta.Entries) != 2 {
		t.Fatalf("ZIP metadata = %#v, err = %v", meta, err)
	}
	destination := t.TempDir()
	if err := os.Chmod(destination, 0700); err != nil {
		t.Fatal(err)
	}
	result, err := ExtractArchiveBytes(context.Background(), zipData, meta.SourceSHA256, destination, DefaultArchiveLimits())
	if err != nil || !result.Complete || len(result.Artifacts) != 1 {
		t.Fatalf("ZIP extraction = %#v, err = %v", result, err)
	}
	if got, err := os.ReadFile(filepath.Join(destination, "dir", "flag.txt")); err != nil || string(got) != "CTF{bounded}\n" {
		t.Fatalf("extracted content = %q, err = %v", got, err)
	}
	if result.Artifacts[0].DestinationRelativePath != "dir/flag.txt" {
		t.Fatalf("relative artifact path = %q", result.Artifacts[0].DestinationRelativePath)
	}
}

func TestArchiveRejectsTraversalAndUnsupportedExtraction(t *testing.T) {
	bad := makeZIP(t, map[string]string{"../escape": "nope"})
	if _, err := IdentifyArchiveBytes(context.Background(), bad, "", DefaultArchiveLimits()); err == nil {
		t.Fatal("traversal archive unexpectedly accepted")
	}
	midTraversal := makeZIP(t, map[string]string{"a/../escape": "nope"})
	if _, err := IdentifyArchiveBytes(context.Background(), midTraversal, "", DefaultArchiveLimits()); err == nil {
		t.Fatal("normalized traversal archive unexpectedly accepted")
	}
	unsupported := []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}
	meta, err := IdentifyArchiveBytes(context.Background(), unsupported, "", DefaultArchiveLimits())
	if err != nil || meta.Format != Archive7Z {
		t.Fatalf("7z identification = %#v, err = %v", meta, err)
	}
	result, err := ExtractArchiveBytes(context.Background(), unsupported, meta.SourceSHA256, t.TempDir(), DefaultArchiveLimits())
	if err == nil || !result.Unsupported {
		t.Fatalf("7z extraction = %#v, err = %v", result, err)
	}
}

func TestArchiveTarAndGZIP(t *testing.T) {
	tarData := makeTAR(t, "sample.txt", []byte("tar data"))
	meta, err := IdentifyArchiveBytes(context.Background(), tarData, "", DefaultArchiveLimits())
	if err != nil || meta.Format != ArchiveTAR || len(meta.Entries) != 1 {
		t.Fatalf("TAR metadata = %#v, err = %v", meta, err)
	}
	gzipData := makeGZIP(t, []byte("gzip data"))
	meta, err = IdentifyArchiveBytes(context.Background(), gzipData, "", DefaultArchiveLimits())
	if err != nil || meta.Format != ArchiveGZIP || len(meta.Entries) != 1 {
		t.Fatalf("GZIP metadata = %#v, err = %v", meta, err)
	}
	destination := t.TempDir()
	if err := os.Chmod(destination, 0700); err != nil {
		t.Fatal(err)
	}
	result, err := ExtractArchiveBytes(context.Background(), gzipData, meta.SourceSHA256, destination, DefaultArchiveLimits())
	if err != nil || !result.Complete {
		t.Fatalf("GZIP extraction = %#v, err = %v", result, err)
	}
}

func TestArchiveCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := IdentifyArchiveBytes(ctx, []byte("not archive"), "", DefaultArchiveLimits()); err == nil {
		t.Fatal("cancelled identification unexpectedly succeeded")
	}
}

func TestArchiveRejectsConcatenatedGZIPAndEnforcesRatio(t *testing.T) {
	first := makeGZIP(t, []byte("first"))
	second := makeGZIP(t, []byte("second"))
	concatenated := append(append([]byte(nil), first...), second...)
	if _, err := IdentifyArchiveBytes(context.Background(), concatenated, "", DefaultArchiveLimits()); err == nil {
		t.Fatal("concatenated GZIP unexpectedly accepted")
	}
	compressed := makeGZIP(t, bytes.Repeat([]byte("A"), 1024))
	limits := DefaultArchiveLimits()
	limits.MaxCompressionRatio = 1
	meta, err := IdentifyArchiveBytes(context.Background(), compressed, "", limits)
	if err == nil || !meta.Partial {
		t.Fatalf("unsafe GZIP ratio = %#v, err = %v", meta, err)
	}
}

func TestArchiveEnforcesDeadlineAndTemporaryBudget(t *testing.T) {
	limits := DefaultArchiveLimits()
	limits.Deadline = time.Nanosecond
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := IdentifyArchive(ctx, bytes.NewReader([]byte("not archive")), "", limits); err == nil {
		t.Fatal("cancelled archive unexpectedly succeeded")
	}
	zipData := makeZIP(t, map[string]string{"file.txt": "0123456789"})
	destination := t.TempDir()
	if err := os.Chmod(destination, 0700); err != nil {
		t.Fatal(err)
	}
	limits = DefaultArchiveLimits()
	limits.MaxTempBytes = 4
	result, err := ExtractArchiveBytes(context.Background(), zipData, "", destination, limits)
	if err == nil || !result.Partial {
		t.Fatalf("temporary budget result = %#v, err = %v", result, err)
	}
	if _, statErr := os.Stat(filepath.Join(destination, "file.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("temporary-budget output exists, stat err = %v", statErr)
	}
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	result, err = ExtractArchiveBytes(ctx, zipData, "", destination, DefaultArchiveLimits())
	if err == nil || result.Complete {
		t.Fatalf("cancelled extraction = %#v, err = %v", result, err)
	}
}

func TestArchiveLimitFailuresMarkMetadataPartial(t *testing.T) {
	zipData := makeZIP(t, map[string]string{"one": "1", "two": "2"})
	limits := DefaultArchiveLimits()
	limits.MaxEntries = 1
	meta, err := IdentifyArchiveBytes(context.Background(), zipData, "", limits)
	if err == nil || !meta.Partial {
		t.Fatalf("entry limit metadata = %#v, err = %v", meta, err)
	}
}

func TestArchiveRejectsUnknownZIPSpecialModeAndNilReader(t *testing.T) {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	header := &zip.FileHeader{Name: "irregular"}
	header.CreatorVersion = 3 << 8
	header.ExternalAttrs = uint32(0160000|0600) << 16
	w, err := zw.CreateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("not a regular archive file")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := IdentifyArchiveBytes(context.Background(), b.Bytes(), "", DefaultArchiveLimits()); err == nil {
		t.Fatal("unknown ZIP special mode unexpectedly accepted")
	}
	if _, err := IdentifyArchive(context.Background(), nil, "", DefaultArchiveLimits()); err == nil {
		t.Fatal("nil archive reader unexpectedly accepted")
	}
}

func makeZIP(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, content := range files {
		header := &zip.FileHeader{Name: name}
		if len(content) == 0 && name[len(name)-1] == '/' {
			header.SetMode(os.ModeDir | 0700)
		}
		w, err := zw.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func makeTAR(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0600, Size: int64(len(content))}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func makeGZIP(t *testing.T, content []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	if _, err := zw.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}
