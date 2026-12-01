package forensic

// This file contains the deliberately small archive boundary used by the
// forensic analyzer.  It is native, bounded, and side-effect free until the
// caller explicitly asks for extraction.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	pathpkg "path"
	"path/filepath"
	"strings"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

// ArchiveFormat is an observation about the content of an input.
type ArchiveFormat string

const (
	ArchiveZIP     ArchiveFormat = "zip"
	ArchiveTAR     ArchiveFormat = "tar"
	ArchiveGZIP    ArchiveFormat = "gzip"
	ArchiveBZIP2   ArchiveFormat = "bzip2"
	ArchiveXZ      ArchiveFormat = "xz"
	Archive7Z      ArchiveFormat = "7z"
	ArchiveUnknown ArchiveFormat = "unknown"
)

// ArchiveLimits are hard upper bounds. A zero value is replaced with the
// conservative defaults; non-zero values may only tighten those defaults.
type ArchiveLimits struct {
	MaxInputBytes       int64
	MaxEntries          int
	MaxExtractedBytes   int64
	MaxEntryBytes       int64
	MaxPathBytes        int
	MaxDepth            int
	MaxCompressionRatio int64
	MaxTempBytes        int64
	Deadline            time.Duration
}

const (
	maxArchiveInputBytes  int64 = 512 << 20
	maxArchiveEntries           = 100
	maxArchiveOutputBytes int64 = 100 << 20
	maxArchiveEntryBytes  int64 = 32 << 20
	maxArchivePathBytes         = 4096
	maxArchiveDepth             = 32
	maxArchiveRatio       int64 = 100
	maxArchiveTempBytes   int64 = 100 << 20
	maxArchiveDeadline          = 120 * time.Second
)

// DefaultArchiveLimits returns the unit's conservative limits.
func DefaultArchiveLimits() ArchiveLimits {
	return ArchiveLimits{MaxInputBytes: maxArchiveInputBytes, MaxEntries: maxArchiveEntries, MaxExtractedBytes: maxArchiveOutputBytes, MaxEntryBytes: maxArchiveEntryBytes, MaxPathBytes: maxArchivePathBytes, MaxDepth: maxArchiveDepth, MaxCompressionRatio: maxArchiveRatio, MaxTempBytes: maxArchiveTempBytes, Deadline: maxArchiveDeadline}
}

func (l ArchiveLimits) normalized() (ArchiveLimits, error) {
	d := DefaultArchiveLimits()
	if l.MaxInputBytes == 0 {
		l.MaxInputBytes = d.MaxInputBytes
	}
	if l.MaxEntries == 0 {
		l.MaxEntries = d.MaxEntries
	}
	if l.MaxExtractedBytes == 0 {
		l.MaxExtractedBytes = d.MaxExtractedBytes
	}
	if l.MaxEntryBytes == 0 {
		l.MaxEntryBytes = d.MaxEntryBytes
	}
	if l.MaxPathBytes == 0 {
		l.MaxPathBytes = d.MaxPathBytes
	}
	if l.MaxDepth == 0 {
		l.MaxDepth = d.MaxDepth
	}
	if l.MaxCompressionRatio == 0 {
		l.MaxCompressionRatio = d.MaxCompressionRatio
	}
	if l.MaxTempBytes == 0 {
		l.MaxTempBytes = d.MaxTempBytes
	}
	if l.Deadline == 0 {
		l.Deadline = d.Deadline
	}
	if l.MaxInputBytes <= 0 || l.MaxInputBytes > d.MaxInputBytes || l.MaxEntries <= 0 || l.MaxEntries > d.MaxEntries || l.MaxExtractedBytes <= 0 || l.MaxExtractedBytes > d.MaxExtractedBytes || l.MaxEntryBytes <= 0 || l.MaxEntryBytes > d.MaxEntryBytes || l.MaxPathBytes <= 0 || l.MaxPathBytes > d.MaxPathBytes || l.MaxDepth <= 0 || l.MaxDepth > d.MaxDepth || l.MaxCompressionRatio <= 0 || l.MaxCompressionRatio > d.MaxCompressionRatio || l.MaxTempBytes <= 0 || l.MaxTempBytes > d.MaxTempBytes || l.Deadline <= 0 || l.Deadline > d.Deadline {
		return ArchiveLimits{}, invalidInput("archive limits exceed the hard safety ceiling", nil)
	}
	return l, nil
}

// ArchiveEntry contains bounded metadata and never contains entry bytes.
type ArchiveEntry struct {
	Path           string `json:"path"`
	Type           string `json:"type"`
	SizeBytes      int64  `json:"size_bytes"`
	CompressedSize int64  `json:"compressed_size,omitempty"`
	Mode           uint32 `json:"mode,omitempty"`
	LinkName       string `json:"link_name,omitempty"`
}

// ArchiveMetadata is the content-derived result of identification/inspection.
type ArchiveMetadata struct {
	SourceSHA256 string         `json:"source_sha256"`
	Format       ArchiveFormat  `json:"format"`
	Entries      []ArchiveEntry `json:"entries,omitempty"`
	Partial      bool           `json:"partial,omitempty"`
	Warnings     []string       `json:"warnings,omitempty"`
}

// ArchiveArtifact records one atomically materialized regular file.
type ArchiveArtifact struct {
	SourceSHA256            string        `json:"source_sha256"`
	Format                  ArchiveFormat `json:"format"`
	EntryPath               string        `json:"entry_path"`
	DestinationRelativePath string        `json:"destination_relative_path"`
	SHA256                  string        `json:"sha256"`
	SizeBytes               int64         `json:"size_bytes"`
	Method                  string        `json:"method"`
	Confidence              string        `json:"confidence"`
	VerificationState       string        `json:"verification_state"`
	Partial                 bool          `json:"partial,omitempty"`
}

// ArchiveExtractionResult preserves earlier valid records when a later entry
// fails. Complete is true only after every entry has succeeded.
type ArchiveExtractionResult struct {
	Metadata    ArchiveMetadata   `json:"metadata"`
	Artifacts   []ArchiveArtifact `json:"artifacts,omitempty"`
	Complete    bool              `json:"complete"`
	Partial     bool              `json:"partial"`
	Unsupported bool              `json:"unsupported,omitempty"`
	Warnings    []string          `json:"warnings,omitempty"`
}

// IdentifyArchiveBytes identifies content without trusting a file extension.
func IdentifyArchiveBytes(ctx context.Context, data []byte, sourceHash string, limits ArchiveLimits) (ArchiveMetadata, error) {
	if ctx == nil {
		return ArchiveMetadata{}, invalidInput("a context is required", nil)
	}
	limits, err := limits.normalized()
	if err != nil {
		return ArchiveMetadata{}, err
	}
	ctx, cancel := archiveContext(ctx, limits.Deadline)
	defer cancel()
	if int64(len(data)) > limits.MaxInputBytes {
		return ArchiveMetadata{}, invalidInput("the archive exceeds the input limit", nil)
	}
	if err := ctx.Err(); err != nil {
		return ArchiveMetadata{}, cancellationError(err)
	}
	if sourceHash == "" {
		sourceHash = digestBytes(data)
	}
	result := ArchiveMetadata{SourceSHA256: boundedText(sourceHash, 64), Format: detectArchiveFormat(data)}
	if result.Format == ArchiveUnknown {
		return result, unsupportedInput("the input is not a supported archive format", nil)
	}
	if result.Format == ArchiveBZIP2 || result.Format == ArchiveXZ || result.Format == Archive7Z {
		return result, nil
	}
	return parseArchiveBytes(ctx, data, result, limits)
}

// IdentifyArchiveFile identifies and bounds a regular local archive.
func IdentifyArchiveFile(ctx context.Context, filename string, limits ArchiveLimits) (ArchiveMetadata, error) {
	data, sourceHash, err := readArchiveBytes(ctx, filename, limits)
	if err != nil {
		return ArchiveMetadata{}, err
	}
	return IdentifyArchiveBytes(ctx, data, sourceHash, limits)
}

// IdentifyArchive is the reader form used by callers that already own bytes.
func IdentifyArchive(ctx context.Context, reader io.Reader, sourceHash string, limits ArchiveLimits) (ArchiveMetadata, error) {
	if reader == nil {
		return ArchiveMetadata{}, invalidInput("an archive reader is required", nil)
	}
	var err error
	limits, err = limits.normalized()
	if err != nil {
		return ArchiveMetadata{}, err
	}
	ctx, cancel := archiveContext(ctx, limits.Deadline)
	defer cancel()
	data, err := readBounded(ctx, reader, limits.MaxInputBytes)
	if err != nil {
		return ArchiveMetadata{}, err
	}
	return IdentifyArchiveBytes(ctx, data, sourceHash, limits)
}

// ExtractArchiveFile performs explicit bounded extraction under destination.
func ExtractArchiveFile(ctx context.Context, filename, destination string, limits ArchiveLimits) (ArchiveExtractionResult, error) {
	data, sourceHash, err := readArchiveBytes(ctx, filename, limits)
	if err != nil {
		return ArchiveExtractionResult{}, err
	}
	return extractArchiveBytes(ctx, data, sourceHash, destination, limits)
}

// SafeExtractArchive is a descriptive alias for ExtractArchiveFile.
func SafeExtractArchive(ctx context.Context, filename, destination string, limits ArchiveLimits) (ArchiveExtractionResult, error) {
	return ExtractArchiveFile(ctx, filename, destination, limits)
}

// ExtractArchiveBytes extracts bytes only when the caller supplies a private
// destination. The source is still hashed and bounded before any write.
func ExtractArchiveBytes(ctx context.Context, data []byte, sourceHash, destination string, limits ArchiveLimits) (ArchiveExtractionResult, error) {
	return extractArchiveBytes(ctx, data, sourceHash, destination, limits)
}

func readArchiveBytes(ctx context.Context, filename string, limits ArchiveLimits) ([]byte, string, error) {
	if ctx == nil {
		return nil, "", invalidInput("a context is required", nil)
	}
	limits, err := limits.normalized()
	if err != nil {
		return nil, "", err
	}
	ctx, cancel := archiveContext(ctx, limits.Deadline)
	defer cancel()
	info, err := os.Lstat(filename)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, "", invalidInput("the archive input must be a regular file", err)
	}
	if info.Size() < 0 || info.Size() > limits.MaxInputBytes {
		return nil, "", invalidInput("the archive exceeds the input limit", nil)
	}
	f, err := os.Open(filename)
	if err != nil {
		return nil, "", invalidInput("the archive cannot be opened", err)
	}
	defer f.Close()
	data, err := readBounded(ctx, f, limits.MaxInputBytes)
	if err != nil {
		return nil, "", err
	}
	return data, digestBytes(data), nil
}

func readBounded(ctx context.Context, r io.Reader, max int64) ([]byte, error) {
	if ctx == nil {
		return nil, invalidInput("a context is required", nil)
	}
	if max <= 0 {
		return nil, invalidInput("a positive input limit is required", nil)
	}
	var b bytes.Buffer
	buf := make([]byte, 32*1024)
	var n int64
	for {
		if err := ctx.Err(); err != nil {
			return nil, cancellationError(err)
		}
		read, err := r.Read(buf)
		n += int64(read)
		if n > max {
			return nil, invalidInput("the archive exceeds the input limit", nil)
		}
		if read > 0 {
			_, _ = b.Write(buf[:read])
		}
		if err == io.EOF {
			return b.Bytes(), nil
		}
		if err != nil {
			return nil, parserError("the archive could not be read", err)
		}
	}
}

func archiveContext(ctx context.Context, deadline time.Duration) (context.Context, context.CancelFunc) {
	if deadline <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, deadline)
}

func digestBytes(data []byte) string { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }

func detectArchiveFormat(data []byte) ArchiveFormat {
	switch {
	case len(data) >= 4 && (bytes.Equal(data[:4], []byte("PK\x03\x04")) || bytes.Equal(data[:4], []byte("PK\x05\x06")) || bytes.Equal(data[:4], []byte("PK\x07\x08"))):
		return ArchiveZIP
	case len(data) >= 2 && bytes.Equal(data[:2], []byte{0x1f, 0x8b}):
		return ArchiveGZIP
	case len(data) >= 3 && bytes.Equal(data[:3], []byte("BZh")):
		return ArchiveBZIP2
	case len(data) >= 6 && bytes.Equal(data[:6], []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}):
		return ArchiveXZ
	case len(data) >= 6 && bytes.Equal(data[:6], []byte{0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c}):
		return Archive7Z
	case len(data) >= 265 && bytes.Equal(data[257:262], []byte("ustar")):
		return ArchiveTAR
	default:
		return ArchiveUnknown
	}
}

func parseArchiveBytes(ctx context.Context, data []byte, result ArchiveMetadata, limits ArchiveLimits) (ArchiveMetadata, error) {
	switch result.Format {
	case ArchiveZIP:
		return parseZIP(ctx, data, result, limits)
	case ArchiveTAR:
		return parseTAR(ctx, data, result, limits)
	case ArchiveGZIP:
		return parseGZIP(ctx, data, result, limits)
	default:
		return result, nil
	}
}

func parseZIP(ctx context.Context, data []byte, result ArchiveMetadata, limits ArchiveLimits) (ArchiveMetadata, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		result.Partial = true
		return result, parserError("the ZIP archive is malformed", err)
	}
	if len(zr.File) > limits.MaxEntries {
		result.Partial = true
		return result, limitError("the archive entry limit was exceeded", nil)
	}
	seen := map[string]bool{}
	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			result.Partial = true
			return result, cancellationError(err)
		}
		entry, err := zipEntry(zf, limits)
		if err != nil {
			result.Partial = true
			return result, err
		}
		if seen[entry.Path] {
			result.Partial = true
			return result, invalidInput("duplicate archive destination", nil)
		}
		seen[entry.Path] = true
		result.Entries = append(result.Entries, entry)
	}
	return result, nil
}

func zipEntry(zf *zip.File, limits ArchiveLimits) (ArchiveEntry, error) {
	name, err := normalizeArchivePath(zf.Name, limits)
	if err != nil {
		return ArchiveEntry{}, err
	}
	mode := zf.Mode()
	typ := "file"
	if strings.HasSuffix(zf.Name, "/") || mode.IsDir() {
		typ = "directory"
	}
	// archive/zip maps unknown Unix file-type bits to a regular file in
	// File.Mode. Inspect the raw Unix mode as well so unknown special types
	// fail closed instead of reaching the filesystem.
	if zf.CreatorVersion>>8 == 3 {
		rawType := uint32(zf.ExternalAttrs>>16) & 0170000
		switch rawType {
		case 0, 0100000, 0040000, 0010000, 0020000, 0060000, 0120000, 0140000:
		default:
			return ArchiveEntry{}, unsupportedInput("archive special entries are not supported", nil)
		}
	}
	fileType := mode & os.ModeType
	if fileType != 0 && fileType != os.ModeDir {
		return ArchiveEntry{}, unsupportedInput("archive special entries are not supported", nil)
	}
	if zf.UncompressedSize64 > uint64(limits.MaxEntryBytes) {
		return ArchiveEntry{}, limitError("the archive entry exceeds the size limit", nil)
	}
	if zf.CompressedSize64 == 0 && zf.UncompressedSize64 > 0 {
		return ArchiveEntry{}, limitError("the archive compression ratio is unsafe", nil)
	}
	if zf.CompressedSize64 > 0 && zf.UncompressedSize64 > uint64(limits.MaxCompressionRatio)*zf.CompressedSize64 {
		return ArchiveEntry{}, limitError("the archive compression ratio is unsafe", nil)
	}
	return ArchiveEntry{Path: name, Type: typ, SizeBytes: int64(zf.UncompressedSize64), CompressedSize: int64(zf.CompressedSize64), Mode: uint32(mode.Perm())}, nil
}

func parseTAR(ctx context.Context, data []byte, result ArchiveMetadata, limits ArchiveLimits) (ArchiveMetadata, error) {
	tr := tar.NewReader(bytes.NewReader(data))
	seen := map[string]bool{}
	for i := 0; i < limits.MaxEntries; i++ {
		if err := ctx.Err(); err != nil {
			result.Partial = true
			return result, cancellationError(err)
		}
		h, err := tr.Next()
		if err == io.EOF {
			return result, nil
		}
		if err != nil {
			result.Partial = true
			return result, parserError("the TAR archive is malformed", err)
		}
		entry, err := tarEntry(h, limits)
		if err != nil {
			result.Partial = true
			return result, err
		}
		if seen[entry.Path] {
			result.Partial = true
			return result, invalidInput("duplicate archive destination", nil)
		}
		seen[entry.Path] = true
		result.Entries = append(result.Entries, entry)
		if h.Typeflag == tar.TypeReg || h.Typeflag == tar.TypeRegA {
			if _, err := io.CopyN(io.Discard, tr, h.Size); err != nil {
				result.Partial = true
				return result, parserError("the TAR entry is truncated", err)
			}
		}
	}
	result.Partial = true
	return result, limitError("the archive entry limit was exceeded", nil)
}

func tarEntry(h *tar.Header, limits ArchiveLimits) (ArchiveEntry, error) {
	name, err := normalizeArchivePath(h.Name, limits)
	if err != nil {
		return ArchiveEntry{}, err
	}
	if h.Size < 0 || h.Size > limits.MaxEntryBytes {
		return ArchiveEntry{}, limitError("the archive entry exceeds the size limit", nil)
	}
	typ := "file"
	switch h.Typeflag {
	case tar.TypeDir:
		typ = "directory"
	case tar.TypeReg, tar.TypeRegA:
	case tar.TypeGNUSparse:
		return ArchiveEntry{}, unsupportedInput("sparse archive entries are not supported", nil)
	default:
		return ArchiveEntry{}, unsupportedInput("archive links and special entries are not supported", nil)
	}
	return ArchiveEntry{Path: name, Type: typ, SizeBytes: h.Size, Mode: uint32(h.FileInfo().Mode().Perm()), LinkName: h.Linkname}, nil
}

func parseGZIP(ctx context.Context, data []byte, result ArchiveMetadata, limits ArchiveLimits) (ArchiveMetadata, error) {
	if len(data) < 18 {
		result.Partial = true
		return result, parserError("the GZIP stream is truncated", nil)
	}
	raw := bytes.NewReader(data)
	gz, err := gzip.NewReader(raw)
	if err != nil {
		result.Partial = true
		return result, parserError("the GZIP header is malformed", err)
	}
	gz.Multistream(false)
	var out int64
	buf := make([]byte, 32*1024)
	for {
		if err := ctx.Err(); err != nil {
			result.Partial = true
			_ = gz.Close()
			return result, cancellationError(err)
		}
		n, er := gz.Read(buf)
		out += int64(n)
		if out > limits.MaxEntryBytes {
			result.Partial = true
			_ = gz.Close()
			return result, limitError("the archive entry exceeds the size limit", nil)
		}
		if er == io.EOF {
			break
		}
		if er != nil {
			_ = gz.Close()
			return result, parserError("the GZIP stream is malformed", er)
		}
	}
	if err := gz.Close(); err != nil {
		result.Partial = true
		return result, parserError("the GZIP checksum is invalid", err)
	}
	if raw.Len() != 0 {
		result.Partial = true
		return result, parserError("concatenated or trailing GZIP data is not supported", nil)
	}
	if out > limits.MaxExtractedBytes {
		result.Partial = true
		return result, limitError("the extracted byte limit was exceeded", nil)
	}
	compressed := int64(len(data))
	if compressed <= 0 || out > limits.MaxCompressionRatio*compressed {
		result.Partial = true
		return result, limitError("the archive compression ratio is unsafe", nil)
	}
	result.Entries = []ArchiveEntry{{Path: "content", Type: "file", SizeBytes: out}}
	return result, nil
}

func normalizeArchivePath(name string, limits ArchiveLimits) (string, error) {
	if name == "" || len(name) > limits.MaxPathBytes || strings.IndexByte(name, 0) >= 0 {
		return "", invalidInput("the archive path is invalid", nil)
	}
	if strings.ContainsAny(name, "\\") || strings.HasPrefix(name, "/") || strings.HasPrefix(name, "//") || (len(name) >= 2 && name[1] == ':') {
		return "", invalidInput("the archive path is unsafe", nil)
	}
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			return "", invalidInput("the archive path contains a control character", nil)
		}
	}
	for _, part := range strings.Split(strings.TrimSuffix(name, "/"), "/") {
		if part == ".." {
			return "", invalidInput("the archive path contains a traversal component", nil)
		}
	}
	clean := pathpkg.Clean(strings.TrimSuffix(name, "/"))
	if clean == "." || strings.HasPrefix(clean, "../") || clean == ".." {
		return "", invalidInput("the archive path escapes the destination", nil)
	}
	parts := strings.Split(clean, "/")
	if len(parts) > limits.MaxDepth {
		return "", limitError("the archive path depth limit was exceeded", nil)
	}
	for _, part := range parts {
		if part == ".." || part == "" {
			return "", invalidInput("the archive path is unsafe", nil)
		}
	}
	return clean, nil
}

func extractArchiveBytes(ctx context.Context, data []byte, sourceHash, destination string, limits ArchiveLimits) (ArchiveExtractionResult, error) {
	if ctx == nil {
		return ArchiveExtractionResult{}, invalidInput("a context is required", nil)
	}
	limits, err := limits.normalized()
	if err != nil {
		return ArchiveExtractionResult{}, err
	}
	ctx, cancel := archiveContext(ctx, limits.Deadline)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return ArchiveExtractionResult{}, cancellationError(err)
	}
	if int64(len(data)) > limits.MaxInputBytes {
		return ArchiveExtractionResult{}, invalidInput("the archive exceeds the input limit", nil)
	}
	if sourceHash == "" {
		sourceHash = digestBytes(data)
	}
	format := detectArchiveFormat(data)
	result := ArchiveExtractionResult{Metadata: ArchiveMetadata{SourceSHA256: sourceHash, Format: format}}
	if format == ArchiveUnknown {
		return result, unsupportedInput("the input is not a supported archive format", nil)
	}
	if format == ArchiveBZIP2 || format == ArchiveXZ || format == Archive7Z {
		result.Unsupported = true
		return result, coreUnsupportedArchive()
	}
	root, err := validateDestination(destination)
	if err != nil {
		return result, err
	}
	metadata, err := parseArchiveBytes(ctx, data, result.Metadata, limits)
	result.Metadata = metadata
	if err != nil && len(metadata.Entries) == 0 {
		result.Partial = metadata.Partial
		return result, err
	}
	if err != nil {
		result.Partial = true
		return result, err
	}
	if len(metadata.Entries) > limits.MaxEntries {
		return result, limitError("the archive entry limit was exceeded", nil)
	}
	seen := map[string]bool{}
	for _, entry := range metadata.Entries {
		if seen[entry.Path] {
			result.Partial = true
			return result, invalidInput("duplicate archive destination", nil)
		}
		seen[entry.Path] = true
		if entry.Type == "directory" {
			if err := makeSafeDir(root, entry.Path); err != nil {
				result.Partial = true
				return result, err
			}
		}
	}
	result.Metadata = metadata
	switch format {
	case ArchiveZIP:
		err = extractZIP(ctx, data, root, sourceHash, &result, limits)
	case ArchiveTAR:
		err = extractTAR(ctx, data, root, sourceHash, &result, limits)
	case ArchiveGZIP:
		err = extractGZIP(ctx, data, root, sourceHash, &result, limits)
	}
	if err != nil {
		result.Partial = true
		result.Metadata.Partial = true
		return result, err
	}
	result.Complete = true
	return result, nil
}

func validateDestination(destination string) (string, error) {
	if destination == "" || strings.IndexByte(destination, 0) >= 0 {
		return "", invalidInput("the extraction destination is invalid", nil)
	}
	info, err := os.Lstat(destination)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return "", invalidInput("the extraction destination must be an existing directory", err)
	}
	if info.Mode().Perm()&0077 != 0 {
		return "", invalidInput("the extraction destination must be private", nil)
	}
	return filepath.Clean(destination), nil
}

func makeSafeDir(root, relative string) error {
	current := root
	for _, part := range strings.Split(relative, "/") {
		current = filepath.Join(current, part)
		info, err := os.Lstat(current)
		if os.IsNotExist(err) {
			if err := os.Mkdir(current, 0700); err != nil {
				return invalidInput("the extraction directory cannot be created", err)
			}
			continue
		}
		if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return invalidInput("the extraction path is not a directory", err)
		}
	}
	return nil
}

func safeOutputPath(root, relative string, limits ArchiveLimits) (string, error) {
	clean, err := normalizeArchivePath(relative, limits)
	if err != nil {
		return "", err
	}
	full := filepath.Join(root, filepath.FromSlash(clean))
	rel, err := filepath.Rel(root, full)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", invalidInput("the extraction path escapes the destination", nil)
	}
	return full, nil
}

func extractZIP(ctx context.Context, data []byte, root, sourceHash string, result *ArchiveExtractionResult, limits ArchiveLimits) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return parserError("the ZIP archive is malformed", err)
	}
	var total int64
	var tempUsed int64
	for _, zf := range zr.File {
		if err := ctx.Err(); err != nil {
			return cancellationError(err)
		}
		entry, err := zipEntry(zf, limits)
		if err != nil {
			return err
		}
		if entry.Type != "file" {
			continue
		}
		if total > limits.MaxExtractedBytes-entry.SizeBytes {
			return limitError("the extracted byte limit was exceeded", nil)
		}
		path, err := safeOutputPath(root, entry.Path, limits)
		if err != nil {
			return err
		}
		if _, err := os.Lstat(path); err == nil {
			return invalidInput("the extraction would overwrite an existing path", nil)
		} else if !os.IsNotExist(err) {
			return invalidInput("the extraction path cannot be checked", err)
		}
		f, err := zf.Open()
		if err != nil {
			return parserError("the ZIP entry cannot be opened", err)
		}
		artifact, copyErr := atomicCopy(ctx, f, path, root, entry.SizeBytes, limits.MaxEntryBytes, sourceHash, result.Metadata.Format, entry.Path, limits, &tempUsed)
		_ = f.Close()
		if copyErr != nil {
			return copyErr
		}
		result.Artifacts = append(result.Artifacts, artifact)
		total += artifact.SizeBytes
	}
	return nil
}

func extractTAR(ctx context.Context, data []byte, root, sourceHash string, result *ArchiveExtractionResult, limits ArchiveLimits) error {
	tr := tar.NewReader(bytes.NewReader(data))
	var total int64
	var tempUsed int64
	for {
		if err := ctx.Err(); err != nil {
			return cancellationError(err)
		}
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return parserError("the TAR archive is malformed", err)
		}
		entry, err := tarEntry(h, limits)
		if err != nil {
			return err
		}
		if entry.Type != "file" {
			continue
		}
		if total > limits.MaxExtractedBytes-entry.SizeBytes {
			return limitError("the extracted byte limit was exceeded", nil)
		}
		path, err := safeOutputPath(root, entry.Path, limits)
		if err != nil {
			return err
		}
		if _, err := os.Lstat(path); err == nil {
			return invalidInput("the extraction would overwrite an existing path", nil)
		} else if !os.IsNotExist(err) {
			return invalidInput("the extraction path cannot be checked", err)
		}
		artifact, copyErr := atomicCopy(ctx, tr, path, root, entry.SizeBytes, limits.MaxEntryBytes, sourceHash, result.Metadata.Format, entry.Path, limits, &tempUsed)
		if copyErr != nil {
			return copyErr
		}
		result.Artifacts = append(result.Artifacts, artifact)
		total += artifact.SizeBytes
	}
}

func extractGZIP(ctx context.Context, data []byte, root, sourceHash string, result *ArchiveExtractionResult, limits ArchiveLimits) error {
	raw := bytes.NewReader(data)
	gz, err := gzip.NewReader(raw)
	if err != nil {
		return parserError("the GZIP header is malformed", err)
	}
	gz.Multistream(false)
	defer gz.Close()
	path, err := safeOutputPath(root, "content", limits)
	if err != nil {
		return err
	}
	var tempUsed int64
	artifact, err := atomicCopy(ctx, gz, path, root, -1, limits.MaxEntryBytes, sourceHash, result.Metadata.Format, "content", limits, &tempUsed)
	if err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return parserError("the GZIP checksum is invalid", err)
	}
	if raw.Len() != 0 {
		return parserError("concatenated or trailing GZIP data is not supported", nil)
	}
	if artifact.SizeBytes > limits.MaxCompressionRatio*int64(len(data)) {
		return limitError("the archive compression ratio is unsafe", nil)
	}
	result.Artifacts = append(result.Artifacts, artifact)
	return nil
}

func atomicCopy(ctx context.Context, src io.Reader, destination, root string, expected, max int64, sourceHash string, format ArchiveFormat, entryPath string, limits ArchiveLimits, tempUsed *int64) (ArchiveArtifact, error) {
	if err := makeSafeDir(filepath.Dir(destination), ""); err != nil && !strings.Contains(err.Error(), "unsafe") {
		return ArchiveArtifact{}, err
	}
	if _, err := os.Lstat(destination); err == nil {
		return ArchiveArtifact{}, invalidInput("the extraction would overwrite an existing path", nil)
	}
	tmp, err := os.CreateTemp(filepath.Dir(destination), ".ctfkited-*")
	if err != nil {
		return ArchiveArtifact{}, invalidInput("the temporary extraction file cannot be created", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	_ = tmp.Chmod(0600)
	if tempUsed == nil {
		return ArchiveArtifact{}, internalError("archive temporary budget is unavailable", nil)
	}
	remainingTemp := limits.MaxTempBytes - *tempUsed
	if remainingTemp <= 0 {
		return ArchiveArtifact{}, limitError("the temporary-disk limit was exceeded", nil)
	}
	if max > remainingTemp {
		max = remainingTemp
	}
	hash := sha256.New()
	writer := io.MultiWriter(tmp, hash)
	reader := &archiveContextReader{ctx: ctx, r: io.LimitReader(src, max+1)}
	written, copyErr := io.Copy(writer, reader)
	if copyErr != nil {
		_ = tmp.Close()
		return ArchiveArtifact{}, copyErr
	}
	if written > max || expected >= 0 && written != expected {
		_ = tmp.Close()
		return ArchiveArtifact{}, parserError("the archive entry size is inconsistent", nil)
	}
	*tempUsed += written
	if written > limits.MaxExtractedBytes {
		_ = tmp.Close()
		return ArchiveArtifact{}, limitError("the extracted byte limit was exceeded", nil)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return ArchiveArtifact{}, invalidInput("the temporary extraction file cannot be synced", err)
	}
	if err := tmp.Close(); err != nil {
		return ArchiveArtifact{}, invalidInput("the temporary extraction file cannot be closed", err)
	}
	if err := os.Rename(tmpName, destination); err != nil {
		return ArchiveArtifact{}, invalidInput("the extracted artifact cannot be placed", err)
	}
	rel, _ := filepath.Rel(root, destination)
	return ArchiveArtifact{SourceSHA256: sourceHash, Format: format, EntryPath: entryPath, DestinationRelativePath: filepath.ToSlash(rel), SHA256: hex.EncodeToString(hash.Sum(nil)), SizeBytes: written, Method: "native-archive", Confidence: "low", VerificationState: "observed"}, nil
}

type archiveContextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r *archiveContextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, cancellationError(err)
	}
	return r.r.Read(p)
}

func limitError(message string, cause error) error { return corePartialError(message, cause) }
func corePartialError(message string, cause error) error {
	return core.NewError(core.PartialAnalysis, "archive", message, cause, false)
}
func coreUnsupportedArchive() error {
	return core.NewError(core.UnsupportedInput, "archive extraction", "extraction for this archive format is not supported", nil, false)
}
