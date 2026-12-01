package forensic

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxHeaderReadBytes   = 4096
	maxHeaderReportBytes = 64
	maxMediaTypeBytes    = 128
	maxClassificationLen = 64
	maxMagicMatches      = 8
	hashBufferBytes      = 32 * 1024
)

// Inspection is the bounded result of a single local file inspection. It
// contains metadata and observations, never source bytes or an unbounded path.
type Inspection struct {
	SizeBytes      int64               `json:"size_bytes"`
	Permissions    uint32              `json:"permissions"`
	ModifiedAt     time.Time           `json:"modified_at"`
	Regular        bool                `json:"regular"`
	SHA256         string              `json:"sha256"`
	MediaType      string              `json:"media_type"`
	Classification string              `json:"classification"`
	HeaderHex      string              `json:"header_hex,omitempty"`
	Magic          []MagicObservation  `json:"magic,omitempty"`
	Strings        []StringObservation `json:"strings,omitempty"`
	Candidates     []FlagCandidate     `json:"candidates,omitempty"`
}

// MagicObservation records one fixed, content-derived signature and its byte
// offset. Signature bytes are rendered as bounded lowercase hexadecimal.
type MagicObservation struct {
	Name           string             `json:"name"`
	Offset         int64              `json:"offset"`
	Length         int64              `json:"length"`
	SignatureHex   string             `json:"signature_hex"`
	Classification string             `json:"classification"`
	Evidence       []core.EvidenceRef `json:"evidence,omitempty"`
}

type inspectFile interface {
	io.Reader
	io.Seeker
	Stat() (os.FileInfo, error)
	Close() error
}

type lstatFunc func(string) (os.FileInfo, error)
type openFileFunc func(string) (inspectFile, error)

// InspectFile validates and reads one local regular file under maxBytes. It
// streams the digest, bounds every retained field, checks cancellation, and
// rejects an observable input change rather than returning false-success.
func InspectFile(ctx context.Context, path string, maxBytes int64) (Inspection, error) {
	return InspectFileWithOptions(ctx, path, maxBytes, ScanOptions{})
}

// InspectFileWithOptions performs the accepted P05-U001 inspection and adds
// the bounded P05-U002 observations requested by options.
func InspectFileWithOptions(ctx context.Context, path string, maxBytes int64, options ScanOptions) (Inspection, error) {
	return inspectFileWithOptions(ctx, path, maxBytes, options, os.Lstat, func(name string) (inspectFile, error) {
		file, err := os.Open(name)
		if err != nil {
			return nil, err
		}
		return file, nil
	})
}

func inspectFileWith(ctx context.Context, path string, maxBytes int64, lstat lstatFunc, open openFileFunc) (Inspection, error) {
	return inspectFileWithOptions(ctx, path, maxBytes, ScanOptions{}, lstat, open)
}

func inspectFileWithOptions(ctx context.Context, path string, maxBytes int64, options ScanOptions, lstat lstatFunc, open openFileFunc) (Inspection, error) {
	var result Inspection
	if ctx == nil {
		return result, invalidInput("a context is required", nil)
	}
	if err := ctx.Err(); err != nil {
		return result, cancellationError(err)
	}
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return result, invalidInput("the file reference is invalid", nil)
	}
	if maxBytes <= 0 {
		return result, invalidInput("a positive file-size limit is required", nil)
	}
	scanner, err := newScanState(options)
	if err != nil {
		return result, err
	}

	initial, err := lstat(path)
	if err != nil {
		return result, invalidInput("the input file cannot be inspected", err)
	}
	if initial.Mode()&os.ModeSymlink != 0 || !initial.Mode().IsRegular() {
		return result, unsupportedInput("the input must be a regular file", nil)
	}
	if initial.Size() < 0 || initial.Size() > maxBytes {
		return result, invalidInput("the input exceeds the configured file-size limit", nil)
	}

	file, err := open(path)
	if err != nil {
		return result, invalidInput("the input file cannot be opened", err)
	}
	defer file.Close()

	opened, err := file.Stat()
	if err != nil {
		return result, invalidInput("the input file metadata cannot be read", err)
	}
	if !opened.Mode().IsRegular() || !sameSnapshot(initial, opened) {
		return result, invalidInput("the input file changed during validation", nil)
	}

	header, err := readHeader(ctx, file)
	if err != nil {
		return result, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return result, internalError("the input file cannot be rewound", err)
	}

	digest, bytesRead, err := streamDigestWithScan(ctx, file, maxBytes, scanner)
	if err != nil {
		return result, err
	}
	final, err := file.Stat()
	if err != nil {
		return result, invalidInput("the input file metadata cannot be rechecked", err)
	}
	if !sameSnapshot(opened, final) || bytesRead != final.Size() {
		return result, invalidInput("the input file changed during inspection", nil)
	}
	if err := ctx.Err(); err != nil {
		return result, cancellationError(err)
	}
	stringsFound, magic, candidates := scanner.observations()
	stringsFound, magic, candidates = attachEvidence(hex.EncodeToString(digest[:]), stringsFound, magic, candidates)

	result = Inspection{
		SizeBytes:   final.Size(),
		Permissions: uint32(final.Mode().Perm()),
		ModifiedAt:  final.ModTime().UTC(),
		Regular:     true,
		SHA256:      hex.EncodeToString(digest[:]),
		MediaType:   mediaTypeFor(header),
		HeaderHex:   boundedHeaderHex(header),
		Magic:       magic,
		Strings:     stringsFound,
		Candidates:  candidates,
	}
	result.Classification = classificationFor(result.Magic, result.MediaType)
	return result, nil
}

func readHeader(ctx context.Context, file io.Reader) ([]byte, error) {
	buffer := make([]byte, maxHeaderReadBytes)
	reader := contextReader{ctx: ctx, reader: file}
	read := 0
	for read < len(buffer) {
		n, err := reader.Read(buffer[read:])
		read += n
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, cancellationError(err)
			}
			return nil, invalidInput("the input header cannot be read", err)
		}
		if n == 0 {
			return nil, invalidInput("the input header read made no progress", nil)
		}
	}
	return buffer[:read], nil
}

func streamDigest(ctx context.Context, file io.Reader, maxBytes int64) ([sha256.Size]byte, int64, error) {
	return streamDigestWithScan(ctx, file, maxBytes, nil)
}

func streamDigestWithScan(ctx context.Context, file io.Reader, maxBytes int64, scanner *scanState) ([sha256.Size]byte, int64, error) {
	var zero [sha256.Size]byte
	hash := sha256.New()
	limit := maxBytes
	if maxBytes < int64(^uint64(0)>>1) {
		limit++
	}
	reader := io.LimitReader(contextReader{ctx: ctx, reader: file}, limit)
	buffer := make([]byte, hashBufferBytes)
	var bytesRead int64
	for {
		read, err := reader.Read(buffer)
		if read > 0 {
			if _, writeErr := hash.Write(buffer[:read]); writeErr != nil {
				return zero, bytesRead, internalError("the input digest cannot be updated", writeErr)
			}
			if scanner != nil {
				scanner.consume(buffer[:read])
			}
			bytesRead += int64(read)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return zero, bytesRead, cancellationError(err)
			}
			return zero, bytesRead, invalidInput("the input file cannot be read", err)
		}
		if read == 0 {
			return zero, bytesRead, invalidInput("the input file read made no progress", nil)
		}
	}
	if bytesRead > maxBytes {
		return zero, bytesRead, invalidInput("the input exceeds the configured file-size limit", nil)
	}
	if scanner != nil {
		if err := ctx.Err(); err != nil {
			return zero, bytesRead, cancellationError(err)
		}
		scanner.finish()
	}
	var digest [sha256.Size]byte
	copy(digest[:], hash.Sum(nil))
	return digest, bytesRead, nil
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader contextReader) Read(p []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(p)
}

type signature struct {
	name           string
	offset         int
	bytes          []byte
	classification string
}

var signatures = []signature{
	{name: "elf", bytes: []byte{0x7f, 'E', 'L', 'F'}, classification: "executable"},
	{name: "png", bytes: []byte{0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}, classification: "image"},
	{name: "jpeg", bytes: []byte{0xff, 0xd8, 0xff}, classification: "image"},
	{name: "gif", bytes: []byte{'G', 'I', 'F', '8'}, classification: "image"},
	{name: "pdf", bytes: []byte{'%', 'P', 'D', 'F', '-'}, classification: "document"},
	{name: "zip", bytes: []byte{'P', 'K', 0x03, 0x04}, classification: "archive"},
	{name: "zip-empty", bytes: []byte{'P', 'K', 0x05, 0x06}, classification: "archive"},
	{name: "gzip", bytes: []byte{0x1f, 0x8b}, classification: "compressed"},
	{name: "bzip2", bytes: []byte{'B', 'Z', 'h'}, classification: "compressed"},
	{name: "xz", bytes: []byte{0xfd, '7', 'z', 'X', 'Z', 0x00}, classification: "compressed"},
	{name: "7z", bytes: []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}, classification: "archive"},
	{name: "rar", bytes: []byte{'R', 'a', 'r', '!', 0x1a, 0x07}, classification: "archive"},
	{name: "pcapng", bytes: []byte{0x0a, 0x0d, 0x0d, 0x0a}, classification: "packet-capture"},
	{name: "pcap", bytes: []byte{0xd4, 0xc3, 0xb2, 0xa1}, classification: "packet-capture"},
	{name: "pcap-ns", bytes: []byte{0x4d, 0x3c, 0xb2, 0xa1}, classification: "packet-capture"},
	{name: "pcap-be", bytes: []byte{0xa1, 0xb2, 0xc3, 0xd4}, classification: "packet-capture"},
	{name: "pcap-ns-be", bytes: []byte{0xa1, 0xb2, 0x3c, 0x4d}, classification: "packet-capture"},
	{name: "tar", bytes: []byte{'u', 's', 't', 'a', 'r'}, classification: "archive"},
}

func detectMagic(header []byte) []MagicObservation {
	observations := make([]MagicObservation, 0, maxMagicMatches)
	for _, candidate := range signatures {
		if candidate.offset+len(candidate.bytes) > len(header) || !hasBytesAt(header, candidate.offset, candidate.bytes) {
			continue
		}
		observations = append(observations, MagicObservation{
			Name:           candidate.name,
			Offset:         int64(candidate.offset),
			SignatureHex:   hex.EncodeToString(candidate.bytes),
			Classification: candidate.classification,
		})
		if len(observations) == maxMagicMatches {
			break
		}
	}
	if len(header) >= 262 && string(header[257:262]) == "ustar" && len(observations) < maxMagicMatches {
		observations = append(observations, MagicObservation{
			Name:           "tar",
			Offset:         257,
			SignatureHex:   hex.EncodeToString(header[257:262]),
			Classification: "archive",
		})
	}
	return observations
}

func hasBytesAt(source []byte, offset int, wanted []byte) bool {
	if offset < 0 || offset+len(wanted) > len(source) {
		return false
	}
	for index, value := range wanted {
		if source[offset+index] != value {
			return false
		}
	}
	return true
}

func classificationFor(magic []MagicObservation, mediaType string) string {
	if len(magic) == 0 {
		if strings.HasPrefix(mediaType, "text/") {
			return "text"
		}
		return "unknown"
	}
	classification := magic[0].Classification
	for _, observation := range magic[1:] {
		if observation.Classification != classification {
			return "ambiguous"
		}
	}
	return boundedText(classification, maxClassificationLen)
}

func mediaTypeFor(header []byte) string {
	if len(header) == 0 {
		return "application/octet-stream"
	}
	return boundedText(http.DetectContentType(header), maxMediaTypeBytes)
}

func boundedHeaderHex(header []byte) string {
	limit := len(header)
	if limit > maxHeaderReportBytes {
		limit = maxHeaderReportBytes
	}
	return hex.EncodeToString(header[:limit])
}

func boundedText(value string, limit int) string {
	if len(value) <= limit {
		return value
	}
	return value[:limit]
}

func sameSnapshot(before, after os.FileInfo) bool {
	return before.Mode().Perm() == after.Mode().Perm() && before.Size() == after.Size() && before.ModTime().Equal(after.ModTime())
}

func invalidInput(message string, cause error) error {
	return core.NewError(core.InvalidInput, "forensic input inspection", boundedText(message, 160), cause, false)
}

func unsupportedInput(message string, cause error) error {
	return core.NewError(core.UnsupportedInput, "forensic input inspection", boundedText(message, 160), cause, false)
}

func internalError(message string, cause error) error {
	return core.NewError(core.Internal, "forensic input inspection", boundedText(message, 160), cause, false)
}

func cancellationError(cause error) error {
	if cause == nil {
		cause = context.Canceled
	}
	if errors.Is(cause, context.DeadlineExceeded) {
		return core.NewError(core.Timeout, "forensic input inspection", "forensic input inspection timed out", cause, true)
	}
	return core.NewError(core.Cancelled, "forensic input inspection", "forensic input inspection was cancelled", cause, true)
}
