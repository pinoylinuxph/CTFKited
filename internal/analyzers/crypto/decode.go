package crypto

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	decodeBase64      = "base64"
	decodeBase64URL   = "base64url"
	decodeBase32      = "base32"
	decodeHex         = "hex"
	decodeBinaryASCII = "binary-ascii"
	decodeURL         = "url"

	maxDecodeWarningBytes     = maxCryptoSignalDetail
	decodeChunkBytes          = 1024
	maxDecodeHypothesisInputs = maxCryptoCandidates
)

var defaultDecodeHypotheses = []string{
	decodeBase64,
	decodeBase64URL,
	decodeBase32,
	decodeHex,
	decodeBinaryASCII,
	decodeURL,
}

// DecodeRequest describes one bounded, one-stage decoding operation. Input
// must be the immutable NormalizedInput returned by P06-U001.
type DecodeRequest struct {
	Input      NormalizedInput
	Hypotheses []string
}

// DecodedCandidate is a bounded derived value. Output is kept for later
// in-process analyzer stages and is intentionally excluded from JSON.
type DecodedCandidate struct {
	Hypothesis         string                  `json:"hypothesis"`
	Stage              int                     `json:"stage"`
	SourceSHA256       string                  `json:"source_sha256"`
	Output             []byte                  `json:"-"`
	OutputSHA256       string                  `json:"output_sha256"`
	SizeBytes          int64                   `json:"size_bytes"`
	OutputText         string                  `json:"output_text,omitempty"`
	UTF8Valid          bool                    `json:"utf8_valid"`
	VerificationStatus core.VerificationStatus `json:"verification_status"`
}

// DecodeResult contains only bounded candidates and bounded diagnostic
// warnings. TemporaryBytesUsed is always zero because this unit has no disk
// or external-tool operation.
type DecodeResult struct {
	Candidates         []DecodedCandidate `json:"candidates,omitempty"`
	OutputBytes        int64              `json:"output_bytes"`
	TemporaryBytesUsed int64              `json:"temporary_bytes_used"`
	Partial            bool               `json:"partial,omitempty"`
	Warnings           []string           `json:"warnings,omitempty"`
}

// Decode performs the requested strict, one-stage native decodings. A nil
// hypothesis list uses the stable six-name order documented by P06-U002.
func Decode(ctx context.Context, request DecodeRequest, limits InputLimits) (DecodeResult, error) {
	var result DecodeResult
	if ctx == nil {
		return result, invalidInput("a context is required", nil)
	}
	limits, err := limits.normalized()
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, limits.Deadline)
	defer cancel()
	if err := validateDecodeInput(ctx, request.Input, limits); err != nil {
		// Cancellation before decoder work is still a partial analysis: callers
		// must not mistake the empty candidate set for a complete no-match.
		if ctx.Err() != nil {
			result.Partial = true
		}
		return result, err
	}
	hypotheses, err := normalizeDecodeHypotheses(request.Hypotheses)
	if err != nil {
		return result, err
	}

	for index, hypothesis := range hypotheses {
		if err := checkDecodeContext(ctx); err != nil {
			result.Partial = true
			return result, cancellationError(err)
		}
		if len(result.Candidates) >= limits.MaxCandidates {
			result.Partial = true
			addDecodeWarning(&result, limits.MaxEvidence, "crypto candidate limit reached")
			return result, partialError("crypto decode candidate limit reached", nil)
		}
		remaining := limits.MaxOutputBytes - result.OutputBytes
		if remaining <= 0 {
			result.Partial = true
			addDecodeWarning(&result, limits.MaxEvidence, "crypto decoded output limit reached")
			return result, partialError("crypto decoded output limit reached", nil)
		}

		decoded, decodeErr := decodeHypothesis(ctx, request.Input.Bytes, hypothesis, remaining)
		if decodeErr != nil {
			if isDecodeCancellation(decodeErr) {
				result.Partial = true
				return result, cancellationError(decodeErr)
			}
			result.Partial = true
			addDecodeWarning(&result, limits.MaxEvidence, fmt.Sprintf("%s: %s", hypothesis, bounded(decodeErr.Error(), maxDecodeWarningBytes)))
			if index == len(hypotheses)-1 && len(result.Candidates) == 0 {
				return result, partialError("no requested crypto hypothesis decoded successfully", nil)
			}
			continue
		}
		if int64(len(decoded)) > remaining {
			result.Partial = true
			addDecodeWarning(&result, limits.MaxEvidence, "crypto decoded output limit reached")
			return result, partialError("crypto decoded output limit reached", nil)
		}
		candidate, candidateErr := makeDecodedCandidate(ctx, request.Input.SourceSHA256, hypothesis, decoded)
		if candidateErr != nil {
			if isDecodeCancellation(candidateErr) {
				result.Partial = true
				return result, cancellationError(candidateErr)
			}
			result.Partial = true
			addDecodeWarning(&result, limits.MaxEvidence, "decoded candidate could not be recorded")
			return result, partialError("decoded candidate could not be recorded", candidateErr)
		}
		result.OutputBytes += int64(len(decoded))
		result.Candidates = append(result.Candidates, candidate)
	}

	if len(result.Candidates) == 0 {
		result.Partial = true
		return result, partialError("no requested crypto hypothesis decoded successfully", nil)
	}
	if len(result.Warnings) > 0 {
		result.Partial = true
		return result, partialError("one or more crypto hypotheses were not decoded", nil)
	}
	return result, nil
}

// DecodeInput is a descriptive alias for callers that prefer the input-stage
// naming used by AnalyzeInput.
func DecodeInput(ctx context.Context, request DecodeRequest, limits InputLimits) (DecodeResult, error) {
	return Decode(ctx, request, limits)
}

func validateDecodeInput(ctx context.Context, input NormalizedInput, limits InputLimits) error {
	if err := checkDecodeContext(ctx); err != nil {
		return cancellationError(err)
	}
	if input.SizeBytes < 0 || input.SizeBytes != int64(len(input.Bytes)) {
		return invalidInput("normalized crypto input size does not match source bytes", nil)
	}
	if input.SizeBytes > limits.MaxInputBytes {
		return invalidInput("normalized crypto input exceeds the size limit", nil)
	}
	if input.SourceSHA256 == "" {
		return invalidInput("normalized crypto input has no source identity", nil)
	}
	if len(input.SourceSHA256) != sha256.Size*2 || !lowerHexString(input.SourceSHA256) {
		return invalidInput("normalized crypto input source identity is not a canonical SHA-256", nil)
	}
	digest, err := hashDecodeBytesContext(ctx, input.Bytes)
	if err != nil {
		return cancellationError(err)
	}
	if input.SourceSHA256 != hex.EncodeToString(digest[:]) {
		return invalidInput("normalized crypto input source identity does not match bytes", nil)
	}
	return nil
}

func normalizeDecodeHypotheses(requested []string) ([]string, error) {
	if requested == nil {
		return append([]string(nil), defaultDecodeHypotheses...), nil
	}
	if len(requested) > maxDecodeHypothesisInputs {
		return nil, invalidInput("too many crypto decode hypotheses", nil)
	}
	seen := make(map[string]struct{}, len(requested))
	result := make([]string, 0, len(requested))
	for _, hypothesis := range requested {
		if _, exists := seen[hypothesis]; exists {
			continue
		}
		switch hypothesis {
		case decodeBase64, decodeBase64URL, decodeBase32, decodeHex, decodeBinaryASCII, decodeURL:
			seen[hypothesis] = struct{}{}
			result = append(result, hypothesis)
		default:
			return nil, invalidInput("unsupported crypto decode hypothesis", nil)
		}
	}
	if len(result) == 0 {
		return nil, invalidInput("at least one crypto decode hypothesis is required", nil)
	}
	return result, nil
}

func decodeHypothesis(ctx context.Context, input []byte, hypothesis string, maxOutput int64) ([]byte, error) {
	if err := checkDecodeContext(ctx); err != nil {
		return nil, err
	}
	switch hypothesis {
	case decodeBase64:
		return decodeBase64Value(ctx, input, false, maxOutput)
	case decodeBase64URL:
		return decodeBase64Value(ctx, input, true, maxOutput)
	case decodeBase32:
		return decodeBase32Value(ctx, input, maxOutput)
	case decodeHex:
		return decodeHexValue(ctx, input, maxOutput)
	case decodeBinaryASCII:
		return decodeBinaryASCIIValue(ctx, input, maxOutput)
	case decodeURL:
		return decodeURLValue(ctx, input, maxOutput)
	default:
		return nil, fmt.Errorf("unsupported hypothesis")
	}
}

func decodeBase64Value(ctx context.Context, input []byte, urlSafe bool, maxOutput int64) ([]byte, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("empty input")
	}
	for index, value := range input {
		if index%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		if isASCIIWhitespace(value) {
			return nil, fmt.Errorf("whitespace is not allowed")
		}
	}
	padded := containsByte(input, '=')
	var encoding *base64.Encoding
	if urlSafe {
		encoding = base64.RawURLEncoding.Strict()
	} else {
		encoding = base64.RawStdEncoding.Strict()
	}
	if padded {
		if len(input)%4 != 0 || !validBase64Padding(input, urlSafe) {
			return nil, fmt.Errorf("invalid padding or block length")
		}
		if urlSafe {
			encoding = base64.URLEncoding.Strict()
		} else {
			encoding = base64.StdEncoding.Strict()
		}
	} else if len(input)%4 == 1 {
		return nil, fmt.Errorf("invalid unpadded block length")
	}
	decodedLength := encoding.DecodedLen(len(input))
	if int64(decodedLength) > maxOutput {
		return nil, fmt.Errorf("decoded output exceeds the configured limit")
	}
	return decodeBase64Chunks(ctx, encoding, input, decodedLength)
}

func decodeBase64Chunks(ctx context.Context, encoding *base64.Encoding, input []byte, decodedLength int) ([]byte, error) {
	output := make([]byte, decodedLength)
	written := 0
	for start := 0; start < len(input); {
		if err := checkDecodeContext(ctx); err != nil {
			return nil, err
		}
		end := start + decodeChunkBytes*4
		if end > len(input) {
			end = len(input)
		}
		if end < len(input) {
			end -= end % 4
		}
		if end <= start {
			end = len(input)
		}
		length, err := encoding.Decode(output[written:], input[start:end])
		if err != nil {
			return nil, fmt.Errorf("invalid alphabet or encoding")
		}
		written += length
		start = end
	}
	return output[:written], nil
}

func validBase64Padding(input []byte, urlSafe bool) bool {
	padding := 0
	for index := len(input) - 1; index >= 0 && input[index] == '='; index-- {
		padding++
	}
	if padding < 1 || padding > 2 {
		return false
	}
	for index := 0; index < len(input)-padding; index++ {
		if input[index] == '=' || !base64AlphabetByte(input[index], urlSafe) {
			return false
		}
	}
	for index := len(input) - padding; index < len(input); index++ {
		if input[index] != '=' {
			return false
		}
	}
	dataLength := len(input) - padding
	if padding == 2 && dataLength%4 != 2 {
		return false
	}
	if padding == 1 && dataLength%4 != 3 {
		return false
	}
	return true
}

func base64AlphabetByte(value byte, urlSafe bool) bool {
	if value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' || value >= '0' && value <= '9' {
		return true
	}
	if urlSafe {
		return value == '-' || value == '_'
	}
	return value == '+' || value == '/'
}

func decodeBase32Value(ctx context.Context, input []byte, maxOutput int64) ([]byte, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("empty input")
	}
	for index, value := range input {
		if index%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		if value >= 'a' && value <= 'z' || isASCIIWhitespace(value) {
			return nil, fmt.Errorf("lowercase or whitespace is not allowed")
		}
		if value != '=' && !base32AlphabetByte(value) {
			return nil, fmt.Errorf("invalid alphabet")
		}
	}
	padded := containsByte(input, '=')
	var encoding *base32.Encoding
	if padded {
		if len(input)%8 != 0 || !validBase32Padding(input) {
			return nil, fmt.Errorf("invalid padding or block length")
		}
		encoding = base32.StdEncoding.WithPadding('=')
	} else {
		if len(input)%8 == 1 || len(input)%8 == 3 || len(input)%8 == 6 {
			return nil, fmt.Errorf("invalid unpadded block length")
		}
		encoding = base32.StdEncoding.WithPadding(base32.NoPadding)
	}
	if !validBase32TrailingBits(input) {
		return nil, fmt.Errorf("non-zero trailing bits")
	}
	decodedLength := encoding.DecodedLen(len(input))
	if int64(decodedLength) > maxOutput {
		return nil, fmt.Errorf("decoded output exceeds the configured limit")
	}
	return decodeBase32Chunks(ctx, encoding, input, decodedLength)
}

func decodeBase32Chunks(ctx context.Context, encoding *base32.Encoding, input []byte, decodedLength int) ([]byte, error) {
	output := make([]byte, decodedLength)
	written := 0
	for start := 0; start < len(input); {
		if err := checkDecodeContext(ctx); err != nil {
			return nil, err
		}
		end := start + decodeChunkBytes*8
		if end > len(input) {
			end = len(input)
		}
		if end < len(input) {
			end -= end % 8
		}
		if end <= start {
			end = len(input)
		}
		length, err := encoding.Decode(output[written:], input[start:end])
		if err != nil {
			return nil, fmt.Errorf("invalid alphabet or encoding")
		}
		written += length
		start = end
	}
	return output[:written], nil
}

func base32AlphabetByte(value byte) bool {
	return value >= 'A' && value <= 'Z' || value >= '2' && value <= '7'
}

func validBase32Padding(input []byte) bool {
	padding := 0
	for index := len(input) - 1; index >= 0 && input[index] == '='; index-- {
		padding++
	}
	if padding != 1 && padding != 3 && padding != 4 && padding != 6 {
		return false
	}
	for index := 0; index < len(input)-padding; index++ {
		if input[index] == '=' || !base32AlphabetByte(input[index]) {
			return false
		}
	}
	dataLength := len(input) - padding
	switch padding {
	case 6:
		return dataLength%8 == 2
	case 4:
		return dataLength%8 == 4
	case 3:
		return dataLength%8 == 5
	case 1:
		return dataLength%8 == 7
	default:
		return false
	}
}

func validBase32TrailingBits(input []byte) bool {
	dataLength := len(input)
	for dataLength > 0 && input[dataLength-1] == '=' {
		dataLength--
	}
	if dataLength == 0 {
		return false
	}
	value := input[dataLength-1]
	var mask byte
	switch dataLength % 8 {
	case 0:
		return true
	case 2:
		mask = 0x03
	case 4:
		mask = 0x0f
	case 5:
		mask = 0x01
	case 7:
		mask = 0x07
	default:
		return false
	}
	return base32Value(value)&mask == 0
}

func base32Value(value byte) byte {
	if value >= 'A' && value <= 'Z' {
		return value - 'A'
	}
	return value - '2' + 26
}

func decodeHexValue(ctx context.Context, input []byte, maxOutput int64) ([]byte, error) {
	start, end := 0, len(input)
	for start < end && isASCIIWhitespace(input[start]) {
		start++
	}
	for end > start && isASCIIWhitespace(input[end-1]) {
		end--
	}
	if start == end {
		return nil, fmt.Errorf("empty input")
	}
	data := input[start:end]
	if len(data)%2 != 0 {
		return nil, fmt.Errorf("hex input has odd length")
	}
	if int64(len(data)/2) > maxOutput {
		return nil, fmt.Errorf("decoded output exceeds the configured limit")
	}
	for index, value := range data {
		if index%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		if !isHexByte(value) {
			return nil, fmt.Errorf("invalid hexadecimal character")
		}
	}
	output := make([]byte, len(data)/2)
	for start := 0; start < len(data); {
		if err := checkDecodeContext(ctx); err != nil {
			return nil, err
		}
		end := start + decodeChunkBytes*2
		if end > len(data) {
			end = len(data)
		}
		length, err := hex.Decode(output[start/2:], data[start:end])
		if err != nil {
			return nil, fmt.Errorf("invalid hexadecimal encoding")
		}
		start = end
		_ = length
	}
	return output, nil
}

func isHexByte(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func decodeBinaryASCIIValue(ctx context.Context, input []byte, maxOutput int64) ([]byte, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("empty input")
	}
	output := make([]byte, 0, minInt64(maxOutput, int64(len(input)/8)))
	bits := 0
	value := byte(0)
	seenBit := false
	for index, current := range input {
		if index%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		if current == '0' || current == '1' {
			seenBit = true
			value = (value << 1) | (current - '0')
			bits++
			if bits == 8 {
				if int64(len(output)) >= maxOutput {
					return nil, fmt.Errorf("decoded output exceeds the configured limit")
				}
				output = append(output, value)
				bits = 0
				value = 0
			}
			continue
		}
		if !isASCIIWhitespace(current) {
			return nil, fmt.Errorf("binary ASCII contains a non-binary character")
		}
		if bits != 0 {
			return nil, fmt.Errorf("binary ASCII group is not eight bits")
		}
	}
	if !seenBit {
		return nil, fmt.Errorf("empty input")
	}
	if bits != 0 {
		return nil, fmt.Errorf("binary ASCII group is not eight bits")
	}
	return output, nil
}

func decodeURLValue(ctx context.Context, input []byte, maxOutput int64) ([]byte, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("empty input")
	}
	output := make([]byte, 0, minInt64(maxOutput, int64(len(input))))
	for index := 0; index < len(input); index++ {
		if index%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		if input[index] != '%' {
			if int64(len(output)) >= maxOutput {
				return nil, fmt.Errorf("decoded output exceeds the configured limit")
			}
			output = append(output, input[index])
			continue
		}
		if index+2 >= len(input) || !isHexByte(input[index+1]) || !isHexByte(input[index+2]) {
			return nil, fmt.Errorf("invalid percent escape")
		}
		if int64(len(output)) >= maxOutput {
			return nil, fmt.Errorf("decoded output exceeds the configured limit")
		}
		output = append(output, hexValue(input[index+1])<<4|hexValue(input[index+2]))
		index += 2
	}
	return output, nil
}

func hexValue(value byte) byte {
	switch {
	case value >= '0' && value <= '9':
		return value - '0'
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10
	default:
		return value - 'A' + 10
	}
}

func makeDecodedCandidate(ctx context.Context, sourceHash, hypothesis string, output []byte) (DecodedCandidate, error) {
	if err := checkDecodeContext(ctx); err != nil {
		return DecodedCandidate{}, err
	}
	digest, err := hashDecodeBytesContext(ctx, output)
	if err != nil {
		return DecodedCandidate{}, err
	}
	validUTF8, err := utf8ValidDecodeContext(ctx, output)
	if err != nil {
		return DecodedCandidate{}, err
	}
	text := ""
	if validUTF8 {
		text = boundedUTF8String(output, maxDecodeWarningBytes)
	}
	return DecodedCandidate{
		Hypothesis:         hypothesis,
		Stage:              1,
		SourceSHA256:       sourceHash,
		Output:             output,
		OutputSHA256:       hex.EncodeToString(digest[:]),
		SizeBytes:          int64(len(output)),
		OutputText:         text,
		UTF8Valid:          validUTF8,
		VerificationStatus: core.VerificationObserved,
	}, nil
}

func utf8ValidDecodeContext(ctx context.Context, data []byte) (bool, error) {
	for offset := 0; offset < len(data); {
		if err := checkDecodeContext(ctx); err != nil {
			return false, err
		}
		_, size := utf8.DecodeRune(data[offset:])
		if size == 0 {
			return false, nil
		}
		if data[offset] >= utf8.RuneSelf && size == 1 {
			return false, nil
		}
		offset += size
	}
	return true, nil
}

func boundedUTF8String(data []byte, maxBytes int) string {
	if len(data) <= maxBytes {
		return string(data)
	}
	end := maxBytes
	for end > 0 && end < len(data) && !utf8.RuneStart(data[end]) {
		end--
	}
	return string(data[:end])
}

func containsByte(data []byte, target byte) bool {
	for _, value := range data {
		if value == target {
			return true
		}
	}
	return false
}

func lowerHexString(value string) bool {
	for _, character := range []byte(value) {
		if !((character >= '0' && character <= '9') || (character >= 'a' && character <= 'f')) {
			return false
		}
	}
	return true
}

func hashDecodeBytesContext(ctx context.Context, data []byte) ([sha256.Size]byte, error) {
	var digest [sha256.Size]byte
	hasher := sha256.New()
	if err := writeDecodeChunks(ctx, hasher, data); err != nil {
		return digest, err
	}
	copy(digest[:], hasher.Sum(nil))
	return digest, nil
}

func writeDecodeChunks(ctx context.Context, hasher hash.Hash, data []byte) error {
	for start := 0; start < len(data); start += decodeChunkBytes * 32 {
		if err := checkDecodeContext(ctx); err != nil {
			return err
		}
		end := start + decodeChunkBytes*32
		if end > len(data) {
			end = len(data)
		}
		if _, err := hasher.Write(data[start:end]); err != nil {
			return err
		}
	}
	return checkDecodeContext(ctx)
}

func isASCIIWhitespace(value byte) bool {
	switch value {
	case ' ', '\t', '\n', '\r', '\f', '\v':
		return true
	default:
		return false
	}
}

func checkDecodeContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return nil
}

func isDecodeCancellation(err error) bool {
	return err == context.Canceled || err == context.DeadlineExceeded
}

func addDecodeWarning(result *DecodeResult, max int, warning string) {
	if len(result.Warnings) >= max {
		return
	}
	result.Warnings = append(result.Warnings, bounded(warning, maxDecodeWarningBytes))
}

func minInt64(a int64, b int64) int {
	if a < int64(b) {
		return int(a)
	}
	return int(b)
}
