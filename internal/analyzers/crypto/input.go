// Package crypto contains bounded, deterministic cryptography analysis
// primitives. Transformations are deliberately implemented by later units.
package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxCryptoInputBytes     int64 = 512 << 20
	maxCryptoOutputBytes    int64 = 4 << 20
	maxCryptoCandidates           = 128
	maxCryptoEvidence             = 64
	maxCryptoDeadline             = 120 * time.Second
	maxCryptoTemporaryBytes int64 = 1 << 30
	maxCryptoSignalDetail         = 160
)

// SourceKind identifies the input boundary without exposing a path in every
// observation.
type SourceKind string

const (
	SourceText SourceKind = "text"
	SourceFile SourceKind = "file"
)

// InputRequest accepts exactly one source. Text is a pointer so an explicit
// empty string is distinguishable from an omitted source.
type InputRequest struct {
	Text     *string `json:"-"`
	FilePath string  `json:"file_path,omitempty"`
}

// InputLimits are conservative upper bounds. Zero values receive defaults;
// callers may tighten but never exceed the hard ceilings.
type InputLimits struct {
	MaxInputBytes     int64
	MaxOutputBytes    int64
	MaxCandidates     int
	MaxEvidence       int
	MaxTemporaryBytes int64
	Deadline          time.Duration
}

// DefaultInputLimits returns the crypto unit's hard-safe defaults.
func DefaultInputLimits() InputLimits {
	return InputLimits{MaxInputBytes: maxCryptoInputBytes, MaxOutputBytes: maxCryptoOutputBytes, MaxCandidates: maxCryptoCandidates, MaxEvidence: maxCryptoEvidence, MaxTemporaryBytes: maxCryptoTemporaryBytes, Deadline: maxCryptoDeadline}
}

func (l InputLimits) normalized() (InputLimits, error) {
	d := DefaultInputLimits()
	if l.MaxInputBytes == 0 {
		l.MaxInputBytes = d.MaxInputBytes
	}
	if l.MaxOutputBytes == 0 {
		l.MaxOutputBytes = d.MaxOutputBytes
	}
	if l.MaxCandidates == 0 {
		l.MaxCandidates = d.MaxCandidates
	}
	if l.MaxEvidence == 0 {
		l.MaxEvidence = d.MaxEvidence
	}
	if l.MaxTemporaryBytes == 0 {
		l.MaxTemporaryBytes = d.MaxTemporaryBytes
	}
	if l.Deadline == 0 {
		l.Deadline = d.Deadline
	}
	if l.MaxInputBytes <= 0 || l.MaxInputBytes > d.MaxInputBytes || l.MaxOutputBytes <= 0 || l.MaxOutputBytes > d.MaxOutputBytes || l.MaxCandidates <= 0 || l.MaxCandidates > d.MaxCandidates || l.MaxEvidence <= 0 || l.MaxEvidence > d.MaxEvidence || l.MaxTemporaryBytes <= 0 || l.MaxTemporaryBytes > d.MaxTemporaryBytes || l.Deadline <= 0 || l.Deadline > d.Deadline {
		return InputLimits{}, invalidInput("crypto limits exceed the hard safety ceiling", nil)
	}
	return l, nil
}

// NormalizedInput is a bounded source snapshot used by later transformation
// units. Bytes are source bytes, never decoded output.
type NormalizedInput struct {
	Kind            SourceKind `json:"kind"`
	SourceReference string     `json:"source_reference,omitempty"`
	SourceSHA256    string     `json:"source_sha256"`
	SizeBytes       int64      `json:"size_bytes"`
	Bytes           []byte     `json:"-"`
	Text            string     `json:"text,omitempty"`
	TextTruncated   bool       `json:"text_truncated,omitempty"`
	UTF8Valid       bool       `json:"utf8_valid"`
}

// SyntaxObservation is bounded, source-derived evidence. Value is a short
// description, not an unbounded excerpt of input.
type SyntaxObservation struct {
	Method             string                  `json:"method"`
	Offset             int64                   `json:"offset"`
	Length             int64                   `json:"length"`
	Value              string                  `json:"value,omitempty"`
	Confidence         core.Confidence         `json:"confidence"`
	VerificationStatus core.VerificationStatus `json:"verification_status"`
}

// PlausibilitySignal explains one bounded contribution to a score.
type PlausibilitySignal struct {
	Name   string `json:"name"`
	Weight int    `json:"weight"`
	Detail string `json:"detail,omitempty"`
}

// PlausibilityScore ranks a hypothesis without claiming that a transformation
// has been performed or verified.
type PlausibilityScore struct {
	Hypothesis         string                  `json:"hypothesis"`
	Score              int                     `json:"score"`
	Confidence         core.Confidence         `json:"confidence"`
	Capped             bool                    `json:"capped,omitempty"`
	Signals            []PlausibilitySignal    `json:"signals,omitempty"`
	VerificationStatus core.VerificationStatus `json:"verification_status"`
}

// AnalysisResult is the bounded P06-U001 output. Later units add decoded
// candidates and transformation provenance.
type AnalysisResult struct {
	Input              NormalizedInput     `json:"input"`
	Observations       []SyntaxObservation `json:"observations,omitempty"`
	Scores             []PlausibilityScore `json:"scores,omitempty"`
	OutputBytes        int64               `json:"output_bytes"`
	TemporaryBytesUsed int64               `json:"temporary_bytes_used"`
	Partial            bool                `json:"partial,omitempty"`
	Warnings           []string            `json:"warnings,omitempty"`
}

// NormalizeInput validates and snapshots one bounded source.
func NormalizeInput(ctx context.Context, request InputRequest, limits InputLimits) (NormalizedInput, error) {
	if ctx == nil {
		return NormalizedInput{}, invalidInput("a context is required", nil)
	}
	limits, err := limits.normalized()
	if err != nil {
		return NormalizedInput{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Deadline)
	defer cancel()
	if request.Text != nil && request.FilePath != "" {
		return NormalizedInput{}, invalidInput("exactly one crypto input source is required", nil)
	}
	if request.Text == nil && request.FilePath == "" {
		return NormalizedInput{}, invalidInput("a crypto input source is required", nil)
	}
	if request.Text != nil {
		// Check the string length before converting it to a byte slice so an
		// over-limit explicit source cannot trigger a second full allocation.
		if int64(len(*request.Text)) > limits.MaxInputBytes {
			return NormalizedInput{}, invalidInput("the crypto input exceeds the size limit", nil)
		}
		return normalizeBytes(ctx, []byte(*request.Text), SourceText, "", limits)
	}
	return normalizeFile(ctx, request.FilePath, limits)
}

// NormalizeText is a convenience wrapper for explicit text input.
func NormalizeText(ctx context.Context, text string, limits InputLimits) (NormalizedInput, error) {
	return NormalizeInput(ctx, InputRequest{Text: &text}, limits)
}

// NormalizeFile is a convenience wrapper for one local regular file.
func NormalizeFile(ctx context.Context, filename string, limits InputLimits) (NormalizedInput, error) {
	return NormalizeInput(ctx, InputRequest{FilePath: filename}, limits)
}

// AnalyzeInput normalizes one source and computes bounded syntax observations
// and deterministic plausibility scores. It does not execute a decoder.
func AnalyzeInput(ctx context.Context, request InputRequest, limits InputLimits) (AnalysisResult, error) {
	if ctx == nil {
		return AnalysisResult{}, invalidInput("a context is required", nil)
	}
	limits, err := limits.normalized()
	if err != nil {
		return AnalysisResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Deadline)
	defer cancel()
	input, err := NormalizeInput(ctx, request, limits)
	if err != nil {
		return AnalysisResult{}, err
	}
	result := AnalysisResult{Input: input}
	metrics, err := byteRatiosContext(ctx, input.Bytes)
	if err != nil {
		result.Partial = true
		return result, err
	}
	result.Observations, err = syntaxObservations(ctx, input, limits.MaxEvidence, metrics)
	if err != nil {
		result.Partial = true
		return result, err
	}
	result.Scores, err = scoreHypotheses(ctx, input, limits.MaxCandidates, limits.MaxEvidence, metrics)
	if err != nil {
		result.Partial = true
		return result, err
	}
	if err := ctx.Err(); err != nil {
		result.Partial = true
		return result, cancellationError(err)
	}
	result.OutputBytes = estimateOutputBytes(result)
	if result.OutputBytes > limits.MaxOutputBytes {
		result.Partial = true
		result.Warnings = append(result.Warnings, "crypto analysis output limit reached")
		trimAnalysisOutput(&result, limits.MaxOutputBytes)
		result.OutputBytes = estimateOutputBytes(result)
		return result, partialError("crypto analysis output exceeds the configured limit", nil)
	}
	return result, nil
}

// ScorePlausibility scores one named hypothesis using only syntax evidence.
// It never decodes or performs a transformation.
func ScorePlausibility(input NormalizedInput, hypothesis string, maxEvidence int) PlausibilityScore {
	score, _ := scorePlausibilityWithMetricsContext(context.Background(), input, hypothesis, maxEvidence, byteRatios(input.Bytes))
	return score
}

type inputMetrics struct {
	printable  float64
	controls   float64
	whitespace float64
}

func scorePlausibilityWithMetricsContext(ctx context.Context, input NormalizedInput, hypothesis string, maxEvidence int, metrics inputMetrics) (PlausibilityScore, error) {
	if maxEvidence <= 0 || maxEvidence > maxCryptoEvidence {
		maxEvidence = maxCryptoEvidence
	}
	score := PlausibilityScore{Hypothesis: hypothesis, Confidence: core.ConfidenceLow, VerificationStatus: core.VerificationHeuristic}
	data := input.Bytes
	printable, controls, whitespace := metrics.printable, metrics.controls, metrics.whitespace
	if printable >= .95 {
		addSignal(&score, maxEvidence, "printable-ratio", 20, "at least 95% printable bytes")
	}
	if controls == 0 {
		addSignal(&score, maxEvidence, "no-control-bytes", 10, "no ASCII control bytes")
	} else if controls > .10 {
		addSignal(&score, maxEvidence, "control-byte-penalty", -20, "control-byte ratio exceeds 10%")
	}
	if input.UTF8Valid {
		addSignal(&score, maxEvidence, "utf8-valid", 8, "input is valid UTF-8")
	}
	if whitespace > .25 {
		addSignal(&score, maxEvidence, "whitespace-heavy", -8, "whitespace ratio exceeds 25%")
	}

	clean, err := trimSpaceContext(ctx, data)
	if err != nil {
		return score, err
	}
	switch strings.ToLower(hypothesis) {
	case "base64":
		shape, err := base64ShapeContext(ctx, clean, false)
		if err != nil {
			return score, err
		}
		if shape {
			addSignal(&score, maxEvidence, "base64-shape", 45, "length/padding/alphabet fit Base64")
			paddingOffset, err := bytesIndexContext(ctx, clean, '=')
			if err != nil {
				return score, err
			}
			if paddingOffset >= 0 {
				addSignal(&score, maxEvidence, "base64-padding", 10, "padding marker is in a valid Base64 position")
			}
		}
	case "base64url":
		shape, err := base64ShapeContext(ctx, clean, true)
		if err != nil {
			return score, err
		}
		if shape {
			addSignal(&score, maxEvidence, "base64url-shape", 45, "length/alphabet fit Base64URL")
		}
	case "base32":
		shape, err := alphabetShapeContext(ctx, clean, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=")
		if err != nil {
			return score, err
		}
		padding, err := base32PaddingShapeContext(ctx, clean)
		if err != nil {
			return score, err
		}
		if shape && padding && len(clean)%8 == 0 {
			addSignal(&score, maxEvidence, "base32-shape", 45, "alphabet and length fit Base32")
		}
	case "hex":
		shape, err := alphabetShapeContext(ctx, clean, "0123456789abcdefABCDEF")
		if err != nil {
			return score, err
		}
		if len(clean)%2 == 0 && shape {
			addSignal(&score, maxEvidence, "hex-shape", 45, "even-length hexadecimal alphabet")
		}
	case "binary-ascii":
		shape, err := binaryASCIIShapeContext(ctx, clean)
		if err != nil {
			return score, err
		}
		if shape {
			addSignal(&score, maxEvidence, "binary-ascii-shape", 45, "space-separated binary octets")
		}
	case "url":
		percentOffset, err := bytesIndexContext(ctx, clean, '%')
		if err != nil {
			return score, err
		}
		if percentOffset >= 0 {
			addSignal(&score, maxEvidence, "percent-escape-shape", 35, "contains percent escapes")
		}
	case "morse":
		shape, err := morseShapeContext(ctx, clean)
		if err != nil {
			return score, err
		}
		if shape {
			addSignal(&score, maxEvidence, "morse-shape", 35, "dot/dash tokens with bounded separators")
		}
	case "rot13", "caesar", "atbash", "reversal", "single-byte-xor":
		// These transformations require output analysis in later units.
		addSignal(&score, maxEvidence, "transformation-pending", 0, "requires a later transformation unit")
	}
	if score.Score > 100 {
		score.Score = 100
	}
	if score.Score < 0 {
		score.Score = 0
	}
	shapeOnly := true
	for _, signal := range score.Signals {
		switch signal.Name {
		case "printable-ratio", "no-control-bytes", "control-byte-penalty", "utf8-valid", "whitespace-heavy", "transformation-pending":
		default:
			if signal.Name != "base64-padding" {
				continue
			}
			shapeOnly = false
		}
	}
	if shapeOnly && score.Score > 49 {
		score.Score = 49
		score.Capped = true
	}
	if len(score.Signals) == 1 || score.Score < 30 {
		score.Capped = true
		if score.Score > 49 {
			score.Score = 49
		}
	}
	switch {
	case score.Score >= 70:
		score.Confidence = core.ConfidenceMedium
	case score.Score >= 40:
		score.Confidence = core.ConfidenceLow
	default:
		score.Confidence = core.ConfidenceLow
	}
	return score, nil
}

var hypotheses = []string{"base64", "base64url", "base32", "hex", "binary-ascii", "url", "rot13", "caesar", "atbash", "morse", "reversal", "single-byte-xor"}

func scoreHypotheses(ctx context.Context, input NormalizedInput, maxCandidates, maxEvidence int, metrics inputMetrics) ([]PlausibilityScore, error) {
	if maxCandidates > len(hypotheses) {
		maxCandidates = len(hypotheses)
	}
	result := make([]PlausibilityScore, 0, maxCandidates)
	for _, hypothesis := range hypotheses {
		if err := ctx.Err(); err != nil {
			return result, cancellationError(err)
		}
		score, err := scorePlausibilityWithMetricsContext(ctx, input, hypothesis, maxEvidence, metrics)
		if err != nil {
			return result, err
		}
		result = append(result, score)
	}
	sort.SliceStable(result, func(i, j int) bool {
		if result[i].Score != result[j].Score {
			return result[i].Score > result[j].Score
		}
		return result[i].Hypothesis < result[j].Hypothesis
	})
	if len(result) > maxCandidates {
		result = result[:maxCandidates]
	}
	return result, nil
}

func syntaxObservations(ctx context.Context, input NormalizedInput, max int, metrics inputMetrics) ([]SyntaxObservation, error) {
	result := make([]SyntaxObservation, 0, max)
	appendObservation := func(method string, offset, length int64, value string) {
		if len(result) < max {
			result = append(result, SyntaxObservation{Method: method, Offset: offset, Length: length, Value: bounded(value, maxCryptoSignalDetail), Confidence: core.ConfidenceLow, VerificationStatus: core.VerificationObserved})
		}
	}
	data := input.Bytes
	printable, controls, whitespace := metrics.printable, metrics.controls, metrics.whitespace
	appendObservation("crypto.printable-ratio", 0, int64(len(data)), formatRatio(printable))
	appendObservation("crypto.control-ratio", 0, int64(len(data)), formatRatio(controls))
	appendObservation("crypto.whitespace-ratio", 0, int64(len(data)), formatRatio(whitespace))
	appendObservation("crypto.utf8-valid", 0, int64(len(data)), boolString(input.UTF8Valid))
	if len(data) > 0 {
		alphabet, err := alphabetSummaryContext(ctx, data)
		if err != nil {
			return result, err
		}
		appendObservation("crypto.alphabet", 0, int64(len(data)), alphabet)
	}
	appendObservation("crypto.length-modulus", 0, int64(len(data)), fmt.Sprintf("mod2=%d;mod4=%d;mod8=%d", len(data)%2, len(data)%4, len(data)%8))
	shape, err := delimiterAndLineShapeContext(ctx, data)
	if err != nil {
		return result, err
	}
	appendObservation("crypto.delimiter-line-shape", 0, int64(len(data)), shape)
	paddingOffset, err := bytesIndexContext(ctx, data, '=')
	if err != nil {
		return result, err
	}
	if paddingOffset >= 0 {
		appendObservation("crypto.padding", int64(paddingOffset), 1, "padding marker observed")
	}
	return result, nil
}

func normalizeFile(ctx context.Context, filename string, limits InputLimits) (NormalizedInput, error) {
	if filename == "" || strings.IndexByte(filename, 0) >= 0 {
		return NormalizedInput{}, invalidInput("the crypto file reference is invalid", nil)
	}
	fd, err := syscall.Open(filename, syscall.O_RDONLY|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return NormalizedInput{}, unsupportedInput("the crypto input must be a regular file", err)
	}
	f := os.NewFile(uintptr(fd), filepath.Base(filename))
	if f == nil {
		_ = syscall.Close(fd)
		return NormalizedInput{}, invalidInput("the crypto input cannot be opened", nil)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return NormalizedInput{}, unsupportedInput("the crypto input must be a regular file", err)
	}
	if info.Size() < 0 || info.Size() > limits.MaxInputBytes {
		return NormalizedInput{}, invalidInput("the crypto input exceeds the size limit", nil)
	}
	return normalizeReader(ctx, f, SourceFile, filepath.Base(filename), limits)
}

func normalizeBytes(ctx context.Context, data []byte, kind SourceKind, reference string, limits InputLimits) (NormalizedInput, error) {
	if int64(len(data)) > limits.MaxInputBytes {
		return NormalizedInput{}, invalidInput("the crypto input exceeds the size limit", nil)
	}
	return normalizeReader(ctx, bytes.NewReader(data), kind, reference, limits)
}

func normalizeReader(ctx context.Context, reader io.Reader, kind SourceKind, reference string, limits InputLimits) (NormalizedInput, error) {
	hash := sha256.New()
	data := make([]byte, 0, int(min64(limits.MaxInputBytes, maxCryptoOutputBytes)))
	buf := make([]byte, 32*1024)
	var size int64
	for {
		if err := ctx.Err(); err != nil {
			return NormalizedInput{}, cancellationError(err)
		}
		n, err := reader.Read(buf)
		size += int64(n)
		if ctxErr := ctx.Err(); ctxErr != nil {
			return NormalizedInput{}, cancellationError(ctxErr)
		}
		if size > limits.MaxInputBytes {
			return NormalizedInput{}, invalidInput("the crypto input exceeds the size limit", nil)
		}
		if n > 0 {
			_, _ = hash.Write(buf[:n])
			data = append(data, buf[:n]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return NormalizedInput{}, invalidInput("the crypto input cannot be read", err)
		}
	}
	if err := validateBytesContext(ctx, data); err != nil {
		return NormalizedInput{}, err
	}
	valid, err := utf8ValidContext(ctx, data)
	if err != nil {
		return NormalizedInput{}, err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	text := ""
	textTruncated := false
	if valid {
		if int64(len(data)) <= limits.MaxOutputBytes {
			text = string(data)
		} else {
			textTruncated = true
		}
	}
	return NormalizedInput{Kind: kind, SourceReference: bounded(reference, maxCryptoSignalDetail), SourceSHA256: digest, SizeBytes: size, Bytes: data, Text: text, TextTruncated: textTruncated, UTF8Valid: valid}, nil
}

func byteRatios(data []byte) inputMetrics {
	metrics, _ := byteRatiosContext(context.Background(), data)
	return metrics
}

func byteRatiosContext(ctx context.Context, data []byte) (inputMetrics, error) {
	if len(data) == 0 {
		return inputMetrics{}, nil
	}
	var p, c, w int
	for offset, b := range data {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return inputMetrics{}, cancellationError(err)
			}
		}
		if b >= 0x20 && b <= 0x7e {
			p++
		}
		if b < 0x20 || b == 0x7f {
			c++
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			w++
		}
	}
	n := float64(len(data))
	return inputMetrics{printable: float64(p) / n, controls: float64(c) / n, whitespace: float64(w) / n}, nil
}

func validateBytesContext(ctx context.Context, data []byte) error {
	for offset, b := range data {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return cancellationError(err)
			}
		}
		if b == 0 {
			return invalidInput("the crypto input contains NUL bytes", nil)
		}
	}
	return nil
}

func utf8ValidContext(ctx context.Context, data []byte) (bool, error) {
	for offset := 0; offset < len(data); {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return false, cancellationError(err)
			}
		}
		runeValue, size := utf8.DecodeRune(data[offset:])
		if runeValue == utf8.RuneError && size == 1 {
			return false, nil
		}
		offset += size
	}
	return true, nil
}

func trimSpaceContext(ctx context.Context, data []byte) ([]byte, error) {
	start := 0
	for start < len(data) {
		if start%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, cancellationError(err)
			}
		}
		r, size := utf8.DecodeRune(data[start:])
		if r == utf8.RuneError && size == 1 {
			break
		}
		if !unicode.IsSpace(r) {
			break
		}
		start += size
	}
	end := len(data)
	for end > start {
		if end%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return nil, cancellationError(err)
			}
		}
		r, size := utf8.DecodeLastRune(data[start:end])
		if r == utf8.RuneError && size == 1 {
			break
		}
		if !unicode.IsSpace(r) {
			break
		}
		end -= size
	}
	return data[start:end], nil
}

func bytesIndexContext(ctx context.Context, data []byte, target byte) (int, error) {
	for offset, value := range data {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return -1, cancellationError(err)
			}
		}
		if value == target {
			return offset, nil
		}
	}
	return -1, nil
}

func alphabetShapeContext(ctx context.Context, value []byte, alphabet string) (bool, error) {
	if len(value) == 0 {
		return false, nil
	}
	for offset, b := range value {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return false, cancellationError(err)
			}
		}
		if strings.IndexByte(alphabet, b) < 0 {
			return false, nil
		}
	}
	return true, nil
}

func base64ShapeContext(ctx context.Context, value []byte, url bool) (bool, error) {
	if len(value) == 0 || len(value)%4 == 1 {
		return false, nil
	}
	alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	if url {
		alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_="
	}
	valid, err := alphabetShapeContext(ctx, value, alphabet)
	if err != nil || !valid {
		return valid, err
	}
	padding := 0
	firstPadding := -1
	for offset, b := range value {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return false, cancellationError(err)
			}
		}
		if b == '=' {
			padding++
			if firstPadding < 0 {
				firstPadding = offset
			}
		} else if firstPadding >= 0 {
			return false, nil
		}
	}
	if padding == 0 {
		return true, nil
	}
	return padding <= 2 && len(value)%4 == 0 && firstPadding == len(value)-padding, nil
}

func base32PaddingShapeContext(ctx context.Context, value []byte) (bool, error) {
	padding := 0
	firstPadding := -1
	for offset, b := range value {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return false, cancellationError(err)
			}
		}
		if b == '=' {
			padding++
			if firstPadding < 0 {
				firstPadding = offset
			}
		} else if firstPadding >= 0 {
			return false, nil
		}
	}
	if padding == 0 {
		return true, nil
	}
	validCount := padding == 1 || padding == 3 || padding == 4 || padding == 6
	return validCount && firstPadding == len(value)-padding, nil
}

func binaryASCIIShapeContext(ctx context.Context, value []byte) (bool, error) {
	fields := 0
	fieldLength := 0
	for offset, b := range value {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return false, cancellationError(err)
			}
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			if fieldLength != 0 {
				if fieldLength != 8 {
					return false, nil
				}
				fields++
				fieldLength = 0
			}
			continue
		}
		if b != '0' && b != '1' {
			return false, nil
		}
		fieldLength++
	}
	if fieldLength != 0 {
		if fieldLength != 8 {
			return false, nil
		}
		fields++
	}
	return fields > 0, nil
}

func morseShapeContext(ctx context.Context, value []byte) (bool, error) {
	fields := 0
	fieldLength := 0
	for offset, b := range value {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return false, cancellationError(err)
			}
		}
		if b == ' ' || b == '\t' || b == '\r' || b == '\n' {
			if fieldLength != 0 {
				fields++
				fieldLength = 0
			}
			continue
		}
		if b != '.' && b != '-' && b != '|' {
			return false, nil
		}
		fieldLength++
	}
	if fieldLength != 0 {
		fields++
	}
	return fields > 0, nil
}

func delimiterAndLineShapeContext(ctx context.Context, data []byte) (string, error) {
	lines := 1
	maxLine := 0
	currentLine := 0
	blankLines := 0
	delimiters := map[byte]int{'=': 0, ':': 0, ',': 0, ';': 0, '|': 0}
	lineHasContent := false
	for offset, b := range data {
		if offset%32768 == 0 {
			if err := ctx.Err(); err != nil {
				return "", cancellationError(err)
			}
		}
		if _, ok := delimiters[b]; ok {
			delimiters[b]++
		}
		if b == '\n' {
			if currentLine > maxLine {
				maxLine = currentLine
			}
			if !lineHasContent {
				blankLines++
			}
			lines++
			currentLine = 0
			lineHasContent = false
			continue
		}
		currentLine++
		if b != ' ' && b != '\t' && b != '\r' {
			lineHasContent = true
		}
	}
	if currentLine > maxLine {
		maxLine = currentLine
	}
	if len(data) == 0 || !lineHasContent {
		blankLines++
	}
	return fmt.Sprintf("lines=%d;max_line_bytes=%d;blank_lines=%d;delims==%d:%d,%d;%d|%d", lines, maxLine, blankLines, delimiters['='], delimiters[':'], delimiters[','], delimiters[';'], delimiters['|']), nil
}

func alphabetSummaryContext(ctx context.Context, data []byte) (string, error) {
	if len(data) == 0 {
		return "empty", nil
	}
	base64Like, err := alphabetShapeContext(ctx, data, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
	if err != nil {
		return "", err
	}
	if base64Like {
		return "base64-like", nil
	}
	hexLike, err := alphabetShapeContext(ctx, data, "0123456789abcdefABCDEF")
	if err != nil {
		return "", err
	}
	if hexLike {
		return "hex-like", nil
	}
	return "mixed", nil
}
func addSignal(score *PlausibilityScore, max int, name string, weight int, detail string) {
	if len(score.Signals) >= max {
		return
	}
	score.Signals = append(score.Signals, PlausibilitySignal{Name: name, Weight: weight, Detail: bounded(detail, maxCryptoSignalDetail)})
	score.Score += weight
}
func formatRatio(value float64) string { return fmt.Sprintf("%.4f", value) }
func boolString(value bool) string {
	if value {
		return "true"
	}
	return "false"
}
func bounded(value string, max int) string {
	if len(value) <= max {
		return value
	}
	return value[:max]
}
func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}
func estimateOutputBytes(result AnalysisResult) int64 {
	// Marshal a copy with the accounting field cleared so the limit reflects
	// the actual JSON payload, including field names, metadata, and escaping.
	result.OutputBytes = 0
	encoded, err := json.Marshal(result)
	if err != nil {
		return maxCryptoOutputBytes + 1
	}
	return int64(len(encoded))
}

func trimAnalysisOutput(result *AnalysisResult, maxBytes int64) {
	for estimateOutputBytes(*result) > maxBytes && len(result.Scores) > 0 {
		result.Scores = result.Scores[:len(result.Scores)-1]
	}
	for estimateOutputBytes(*result) > maxBytes && len(result.Observations) > 0 {
		result.Observations = result.Observations[:len(result.Observations)-1]
	}
	for estimateOutputBytes(*result) > maxBytes && len(result.Input.Text) > 0 {
		excess := estimateOutputBytes(*result) - maxBytes
		remove := excess
		if remove > int64(len(result.Input.Text)) {
			remove = int64(len(result.Input.Text))
		}
		result.Input.Text = result.Input.Text[:len(result.Input.Text)-int(remove)]
		result.Input.TextTruncated = true
	}
}

func invalidInput(message string, cause error) error {
	return core.NewError(core.InvalidInput, "crypto input", bounded(message, 160), cause, false)
}
func unsupportedInput(message string, cause error) error {
	return core.NewError(core.UnsupportedInput, "crypto input", bounded(message, 160), cause, false)
}
func partialError(message string, cause error) error {
	return core.NewError(core.PartialAnalysis, "crypto input", bounded(message, 160), cause, false)
}
func cancellationError(cause error) error {
	if errors.Is(cause, context.DeadlineExceeded) {
		return core.NewError(core.Timeout, "crypto input", "crypto input analysis timed out", cause, true)
	}
	return core.NewError(core.Cancelled, "crypto input", "crypto input analysis was cancelled", cause, true)
}
