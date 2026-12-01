package forensic

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func writeFixture(t *testing.T, contents []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.bin")
	if err := os.WriteFile(path, contents, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	return path
}

func TestInspectFileProducesExactDigestAndMetadata(t *testing.T) {
	contents := append([]byte{0x7f, 'E', 'L', 'F', 0x02, 0x01}, []byte("fixture payload\n")...)
	path := writeFixture(t, contents)
	expected := sha256.Sum256(contents)
	inspection, err := InspectFile(context.Background(), path, int64(len(contents)))
	if err != nil {
		t.Fatalf("InspectFile() error = %v", err)
	}
	if inspection.SHA256 != hex.EncodeToString(expected[:]) {
		t.Fatalf("SHA256 = %q, want %q", inspection.SHA256, hex.EncodeToString(expected[:]))
	}
	if inspection.SizeBytes != int64(len(contents)) || !inspection.Regular || inspection.Permissions != 0o600 {
		t.Fatalf("metadata = %#v, want size/regular/permissions from fixture", inspection)
	}
	if inspection.Classification != "executable" || len(inspection.Magic) != 1 || inspection.Magic[0].Name != "elf" {
		t.Fatalf("magic/classification = %#v/%q, want ELF executable", inspection.Magic, inspection.Classification)
	}
	if len(inspection.HeaderHex) > maxHeaderReportBytes*2 || len(inspection.MediaType) > maxMediaTypeBytes {
		t.Fatalf("inspection fields exceed bounds: header=%d media=%d", len(inspection.HeaderHex), len(inspection.MediaType))
	}
}

func TestInspectFileWithOptionsReturnsBoundedObservationsAndEvidence(t *testing.T) {
	contents := append([]byte("prefix\x00flag{One}\x00\x00"), []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}...)
	path := writeFixture(t, contents)
	expected := sha256.Sum256(contents)
	inspection, err := InspectFileWithOptions(context.Background(), path, 1024, ScanOptions{
		Patterns:      []string{`flag\{[^}]+\}`},
		MaxCandidates: 1,
	})
	if err != nil {
		t.Fatalf("InspectFileWithOptions() error = %v", err)
	}
	if len(inspection.Strings) != 2 || inspection.Strings[1].Value != "flag{One}" {
		t.Fatalf("strings = %#v, want bounded prefix and flag observations", inspection.Strings)
	}
	if len(inspection.Magic) != 1 || inspection.Magic[0].Name != "png" || inspection.Magic[0].Offset != int64(len("prefix\x00flag{One}\x00\x00")) {
		t.Fatalf("magic = %#v, want embedded PNG at absolute offset", inspection.Magic)
	}
	if len(inspection.Candidates) != 1 || inspection.Candidates[0].VerificationStatus != core.VerificationUnverified {
		t.Fatalf("candidates = %#v, want one unverified candidate", inspection.Candidates)
	}
	if len(inspection.Candidates[0].Evidence) != 1 || inspection.Candidates[0].Evidence[0].Reference != hex.EncodeToString(expected[:]) || inspection.Candidates[0].Evidence[0].Location != "offset=7 length=9" {
		t.Fatalf("candidate evidence = %#v, want hash-linked offset/length", inspection.Candidates[0].Evidence)
	}
	if len(inspection.Magic[0].Evidence) != 1 || inspection.Magic[0].Evidence[0].Reference != hex.EncodeToString(expected[:]) || inspection.Magic[0].Evidence[0].Location != "offset=18 length=8" {
		t.Fatalf("magic evidence = %#v, want hash-linked offset/length", inspection.Magic[0].Evidence)
	}
}

func TestInspectFileHandlesEmptyFile(t *testing.T) {
	inspection, err := InspectFile(context.Background(), writeFixture(t, nil), 1024)
	if err != nil {
		t.Fatalf("InspectFile() error = %v", err)
	}
	empty := sha256.Sum256(nil)
	if inspection.SizeBytes != 0 || inspection.SHA256 != hex.EncodeToString(empty[:]) || inspection.Classification != "unknown" {
		t.Fatalf("empty inspection = %#v, want zero size, empty digest, unknown classification", inspection)
	}
}

func TestInspectFileUsesContentNotExtension(t *testing.T) {
	path := filepath.Join(t.TempDir(), "looks-like-png.png")
	if err := os.WriteFile(path, []byte("ordinary text, not a PNG\n"), 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	inspection, err := InspectFile(context.Background(), path, 1024)
	if err != nil {
		t.Fatalf("InspectFile() error = %v", err)
	}
	if len(inspection.Magic) != 0 || inspection.Classification != "text" {
		t.Fatalf("classification/magic = %q/%#v, want text and no PNG magic", inspection.Classification, inspection.Magic)
	}
}

func TestInspectFileRecognizesBoundedFixedSignatures(t *testing.T) {
	tests := []struct {
		name           string
		contents       []byte
		classification string
		magic          string
	}{
		{name: "png", contents: []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, classification: "image", magic: "png"},
		{name: "pdf", contents: []byte("%PDF-1.7\n"), classification: "document", magic: "pdf"},
		{name: "zip", contents: []byte{'P', 'K', 0x03, 0x04}, classification: "archive", magic: "zip"},
		{name: "pcapng", contents: []byte{0x0a, 0x0d, 0x0d, 0x0a}, classification: "packet-capture", magic: "pcapng"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			inspection, err := InspectFile(context.Background(), writeFixture(t, test.contents), 1024)
			if err != nil {
				t.Fatalf("InspectFile() error = %v", err)
			}
			if inspection.Classification != test.classification || len(inspection.Magic) == 0 || inspection.Magic[0].Name != test.magic {
				t.Fatalf("classification/magic = %q/%#v, want %q/%s", inspection.Classification, inspection.Magic, test.classification, test.magic)
			}
		})
	}
}

func TestInspectFileRecognizesTARHeaderOffset(t *testing.T) {
	contents := make([]byte, 512)
	copy(contents[257:], []byte("ustar\x0000"))
	inspection, err := InspectFile(context.Background(), writeFixture(t, contents), 1024)
	if err != nil {
		t.Fatalf("InspectFile() error = %v", err)
	}
	if inspection.Classification != "archive" || len(inspection.Magic) != 1 || inspection.Magic[0].Name != "tar" || inspection.Magic[0].Offset != 257 {
		t.Fatalf("TAR observation = %#v/%q, want archive at offset 257", inspection.Magic, inspection.Classification)
	}
}

func TestInspectFileRejectsInvalidInputsAndLimits(t *testing.T) {
	path := writeFixture(t, []byte("0123456789"))
	tests := []struct {
		name string
		path string
		max  int64
		kind core.Kind
	}{
		{name: "missing", path: filepath.Join(t.TempDir(), "missing"), max: 1024, kind: core.InvalidInput},
		{name: "directory", path: t.TempDir(), max: 1024, kind: core.UnsupportedInput},
		{name: "nul", path: "fixture\x00.bin", max: 1024, kind: core.InvalidInput},
		{name: "zero limit", path: path, max: 0, kind: core.InvalidInput},
		{name: "oversized", path: path, max: 4, kind: core.InvalidInput},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := InspectFile(context.Background(), test.path, test.max)
			if err == nil || core.KindOf(err) != test.kind {
				t.Fatalf("InspectFile() error = %v (kind %s), want kind %s", err, core.KindOf(err), test.kind)
			}
		})
	}
}

func TestInspectFileRejectsSymlink(t *testing.T) {
	target := writeFixture(t, []byte("target"))
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := InspectFile(context.Background(), link, 1024)
	if err == nil || core.KindOf(err) != core.UnsupportedInput {
		t.Fatalf("InspectFile() error = %v, want unsupported symlink", err)
	}
}

func TestInspectFileRejectsFIFO(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("FIFO fixture requires the Linux primary target")
	}
	path := filepath.Join(t.TempDir(), "fixture.fifo")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("FIFO unavailable: %v", err)
	}
	_, err := InspectFile(context.Background(), path, 1024)
	if err == nil || core.KindOf(err) != core.UnsupportedInput {
		t.Fatalf("InspectFile() error = %v, want unsupported FIFO", err)
	}
}

func TestInspectFileUnreadableFixtureIsHandledOrExplicitlyUnsupported(t *testing.T) {
	path := writeFixture(t, []byte("unreadable fixture"))
	if err := os.Chmod(path, 0o000); err != nil {
		t.Skipf("cannot change fixture permissions: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
	_, err := InspectFile(context.Background(), path, 1024)
	if err == nil {
		t.Skip("test process can read mode-000 files; unreadable permission is unavailable in this environment")
	}
	if core.KindOf(err) != core.InvalidInput {
		t.Fatalf("InspectFile() error kind = %s, want invalid input", core.KindOf(err))
	}
}

func TestInspectFileHonorsCancellation(t *testing.T) {
	path := writeFixture(t, []byte("cancelled"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := InspectFile(ctx, path, 1024)
	if err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("InspectFile() error = %v, want cancelled", err)
	}
}

func TestInspectFileRejectsChangedInputAndClosesHandle(t *testing.T) {
	path := writeFixture(t, bytes.Repeat([]byte("x"), maxHeaderReadBytes*2))
	var wrapped *mutatingFile
	_, err := inspectFileWith(context.Background(), path, int64(maxHeaderReadBytes*4), os.Lstat, func(name string) (inspectFile, error) {
		file, openErr := os.Open(name)
		if openErr != nil {
			return nil, openErr
		}
		wrapped = &mutatingFile{inspectFile: file, mutate: func() {
			if truncateErr := os.Truncate(path, 0); truncateErr != nil {
				t.Fatalf("truncate fixture: %v", truncateErr)
			}
		}}
		return wrapped, nil
	})
	if err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("inspectFileWith() error = %v, want changed-input invalid error", err)
	}
	if wrapped == nil || !wrapped.closed {
		t.Fatal("inspectFileWith() did not close the opened handle after mutation")
	}
}

func TestStreamDigestRejectsOverflowAfterReadBegins(t *testing.T) {
	_, _, err := streamDigest(context.Background(), bytes.NewReader([]byte("0123456789")), 4)
	if err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("streamDigest() error = %v, want overflow invalid error", err)
	}
}

func TestStreamDigestHonorsMidstreamCancellation(t *testing.T) {
	reader := &blockingReader{started: make(chan struct{}), release: make(chan struct{}), data: []byte("payload")}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := make(chan error, 1)
	go func() {
		_, _, err := streamDigest(ctx, reader, 1024)
		result <- err
	}()
	<-reader.started
	cancel()
	close(reader.release)
	err := <-result
	if err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("streamDigest() error = %v, want cancelled", err)
	}
}

func TestInspectFileRejectsCancellationBeforeSuccessReturn(t *testing.T) {
	path := writeFixture(t, []byte("cancel at final stat"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wrapped *cancelOnStatFile
	_, err := inspectFileWith(ctx, path, 1024, os.Lstat, func(name string) (inspectFile, error) {
		file, openErr := os.Open(name)
		if openErr != nil {
			return nil, openErr
		}
		wrapped = &cancelOnStatFile{inspectFile: file, cancel: cancel}
		return wrapped, nil
	})
	if err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("inspectFileWith() error = %v, want final-check cancellation", err)
	}
	if wrapped == nil || !wrapped.closed {
		t.Fatal("inspectFileWith() did not close handle after final-check cancellation")
	}
}

func TestInspectFileRejectsNilContext(t *testing.T) {
	_, err := InspectFile(nil, "fixture", 1024)
	if err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("InspectFile(nil) error = %v, want invalid input", err)
	}
}

func TestInspectFileUnknownContentIsConservative(t *testing.T) {
	inspection, err := InspectFile(context.Background(), writeFixture(t, []byte{0x00, 0x01, 0x02, 0x03}), 1024)
	if err != nil {
		t.Fatalf("InspectFile() error = %v", err)
	}
	if inspection.Classification != "unknown" || len(inspection.Magic) != 0 {
		t.Fatalf("unknown inspection = %#v, want unknown without magic", inspection)
	}
}

func TestInspectFileErrorsAreBoundedAndDoNotExposePath(t *testing.T) {
	path := filepath.Join(t.TempDir(), strings.Repeat("secret", 32), "missing")
	_, err := InspectFile(context.Background(), path, 1024)
	if err == nil || len(err.Error()) > 160 || strings.Contains(err.Error(), "secret") {
		t.Fatalf("InspectFile() error = %q, want bounded path-free error", err)
	}
	if errors.Is(err, os.ErrNotExist) == false {
		// The wrapped cause is intentionally retained for programmatic callers.
		t.Fatalf("InspectFile() error does not retain the underlying cause: %v", err)
	}
}

type mutatingFile struct {
	inspectFile
	mutate func()
	once   sync.Once
	closed bool
}

func (file *mutatingFile) Read(p []byte) (int, error) {
	n, err := file.inspectFile.Read(p)
	file.once.Do(file.mutate)
	return n, err
}

func (file *mutatingFile) Close() error {
	file.closed = true
	return file.inspectFile.Close()
}

type cancelOnStatFile struct {
	inspectFile
	cancel context.CancelFunc
	stats  int
	closed bool
}

func (file *cancelOnStatFile) Stat() (os.FileInfo, error) {
	file.stats++
	info, err := file.inspectFile.Stat()
	if file.stats == 2 {
		file.cancel()
	}
	return info, err
}

func (file *cancelOnStatFile) Close() error {
	file.closed = true
	return file.inspectFile.Close()
}

type blockingReader struct {
	started chan struct{}
	release chan struct{}
	data    []byte
	once    sync.Once
}

func (reader *blockingReader) Read(p []byte) (int, error) {
	reader.once.Do(func() { close(reader.started) })
	<-reader.release
	return copy(p, reader.data), nil
}
