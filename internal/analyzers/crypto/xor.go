package crypto

import (
	"context"
	"fmt"
	"sort"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxXORKeys = 256
)

// XORRequest describes one bounded single-byte XOR ranking operation. A nil
// key list means all byte keys in ascending order; an empty non-nil list is
// invalid.
type XORRequest struct {
	Input NormalizedInput
	Keys  []byte
}

// XORCandidate is a retained, scored one-byte XOR output. Output is kept for
// later in-process analyzer stages and intentionally excluded from JSON.
type XORCandidate struct {
	Key                byte                    `json:"key"`
	KeyHex             string                  `json:"key_hex"`
	Hypothesis         string                  `json:"hypothesis"`
	Stage              int                     `json:"stage"`
	SourceSHA256       string                  `json:"source_sha256"`
	Output             []byte                  `json:"-"`
	OutputSHA256       string                  `json:"output_sha256"`
	SizeBytes          int64                   `json:"size_bytes"`
	OutputText         string                  `json:"output_text,omitempty"`
	UTF8Valid          bool                    `json:"utf8_valid"`
	Score              int                     `json:"score"`
	Signals            []PlausibilitySignal    `json:"signals,omitempty"`
	VerificationStatus core.VerificationStatus `json:"verification_status"`
}

// XORResult contains only bounded retained candidates and diagnostics.
// TemporaryBytesUsed is always zero because this unit has no disk operation.
type XORResult struct {
	Candidates         []XORCandidate `json:"candidates,omitempty"`
	OutputBytes        int64          `json:"output_bytes"`
	TemporaryBytesUsed int64          `json:"temporary_bytes_used"`
	Partial            bool           `json:"partial,omitempty"`
	Warnings           []string       `json:"warnings,omitempty"`
}

// RankSingleByteXOR scores each requested byte key and retains a bounded top
// set. A nil key list enumerates exactly 0x00 through 0xff.
func RankSingleByteXOR(ctx context.Context, request XORRequest, limits InputLimits) (XORResult, error) {
	var result XORResult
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
		if ctx.Err() != nil {
			result.Partial = true
		}
		return result, err
	}
	if len(request.Input.Bytes) == 0 {
		return result, invalidInput("single-byte XOR input is empty", nil)
	}
	keys, err := normalizeXORKeys(request.Keys)
	if err != nil {
		return result, err
	}
	perCandidateBytes := int64(len(request.Input.Bytes))
	retentionCapacity := limits.MaxCandidates
	if byOutput := limits.MaxOutputBytes / perCandidateBytes; byOutput < int64(retentionCapacity) {
		retentionCapacity = int(byOutput)
	}
	if retentionCapacity <= 0 {
		result.Partial = true
		addXORWarning(&result, limits.MaxEvidence, "single-byte XOR output limit is smaller than one candidate")
		return result, partialError("single-byte XOR output limit reached", nil)
	}

	for _, key := range keys {
		if err := checkDecodeContext(ctx); err != nil {
			result.Partial = true
			return result, cancellationError(err)
		}
		output, transformErr := xorBytesContext(ctx, request.Input.Bytes, key)
		if transformErr != nil {
			result.Partial = true
			return result, cancellationError(transformErr)
		}
		score, signals, scoreErr := scoreXOROutput(ctx, output, limits.MaxEvidence)
		if scoreErr != nil {
			result.Partial = true
			return result, cancellationError(scoreErr)
		}
		base, candidateErr := makeDecodedCandidate(ctx, request.Input.SourceSHA256, xorHypothesis(key), output)
		if candidateErr != nil {
			result.Partial = true
			return result, cancellationError(candidateErr)
		}
		candidate := XORCandidate{
			Key:                key,
			KeyHex:             fmt.Sprintf("%02x", key),
			Hypothesis:         xorHypothesis(key),
			Stage:              1,
			SourceSHA256:       base.SourceSHA256,
			Output:             base.Output,
			OutputSHA256:       base.OutputSHA256,
			SizeBytes:          base.SizeBytes,
			OutputText:         base.OutputText,
			UTF8Valid:          base.UTF8Valid,
			Score:              score,
			Signals:            signals,
			VerificationStatus: core.VerificationHeuristic,
		}
		if insertXORCandidate(&result.Candidates, candidate, retentionCapacity) {
			result.OutputBytes = int64(len(result.Candidates)) * perCandidateBytes
		}
	}

	if len(keys) > retentionCapacity {
		result.Partial = true
		if limits.MaxCandidates <= retentionCapacity {
			addXORWarning(&result, limits.MaxEvidence, "single-byte XOR candidate limit reached")
		} else {
			addXORWarning(&result, limits.MaxEvidence, "single-byte XOR output limit reached")
		}
	}
	if len(result.Candidates) == 0 {
		result.Partial = true
		return result, partialError("no single-byte XOR candidate could be retained", nil)
	}
	if err := checkDecodeContext(ctx); err != nil {
		result.Partial = true
		return result, cancellationError(err)
	}
	if result.Partial {
		return result, partialError("single-byte XOR ranking was bounded", nil)
	}
	return result, nil
}

// RankXOR is a concise alias for RankSingleByteXOR.
func RankXOR(ctx context.Context, request XORRequest, limits InputLimits) (XORResult, error) {
	return RankSingleByteXOR(ctx, request, limits)
}

func normalizeXORKeys(requested []byte) ([]byte, error) {
	if requested == nil {
		keys := make([]byte, maxXORKeys)
		for index := range keys {
			keys[index] = byte(index)
		}
		return keys, nil
	}
	if len(requested) == 0 {
		return nil, invalidInput("at least one XOR key is required", nil)
	}
	if len(requested) > maxXORKeys {
		return nil, invalidInput("too many XOR keys", nil)
	}
	seen := make(map[byte]struct{}, len(requested))
	keys := make([]byte, 0, len(requested))
	for _, key := range requested {
		if _, exists := seen[key]; exists {
			continue
		}
		seen[key] = struct{}{}
		keys = append(keys, key)
	}
	return keys, nil
}

func xorHypothesis(key byte) string {
	return fmt.Sprintf("single-byte-xor-0x%02x", key)
}

func xorBytesContext(ctx context.Context, input []byte, key byte) ([]byte, error) {
	output := make([]byte, len(input))
	for offset := 0; offset < len(input); offset += decodeChunkBytes {
		if err := checkDecodeContext(ctx); err != nil {
			return nil, err
		}
		end := offset + decodeChunkBytes
		if end > len(input) {
			end = len(input)
		}
		for index := offset; index < end; index++ {
			output[index] = input[index] ^ key
		}
	}
	return output, checkDecodeContext(ctx)
}

func scoreXOROutput(ctx context.Context, output []byte, maxEvidence int) (int, []PlausibilitySignal, error) {
	if maxEvidence <= 0 || maxEvidence > maxCryptoEvidence {
		maxEvidence = maxCryptoEvidence
	}
	var printable, lettersSpaces, controls int64
	for offset := 0; offset < len(output); offset += decodeChunkBytes {
		if err := checkDecodeContext(ctx); err != nil {
			return 0, nil, err
		}
		end := offset + decodeChunkBytes
		if end > len(output) {
			end = len(output)
		}
		for _, value := range output[offset:end] {
			if value >= 32 && value <= 126 {
				printable++
			}
			if value == ' ' || value >= 'A' && value <= 'Z' || value >= 'a' && value <= 'z' {
				lettersSpaces++
			}
			if value < 32 && value != '\t' && value != '\n' && value != '\r' {
				controls++
			}
		}
	}
	validUTF8, err := utf8ValidDecodeContext(ctx, output)
	if err != nil {
		return 0, nil, err
	}
	length := int64(len(output))
	score := int((printable*60 + lettersSpaces*25) / length)
	if validUTF8 {
		score += 15
	}
	score -= int((controls * 40) / length)
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}
	signals := make([]PlausibilitySignal, 0, maxEvidence)
	addXORSignal(&signals, maxEvidence, "printable-ratio", int((printable*60)/length), "bounded printable ASCII contribution")
	addXORSignal(&signals, maxEvidence, "letter-space-ratio", int((lettersSpaces*25)/length), "bounded ASCII letter/space contribution")
	if validUTF8 {
		addXORSignal(&signals, maxEvidence, "utf8-valid", 15, "derived output is valid UTF-8")
	}
	if controls > 0 {
		addXORSignal(&signals, maxEvidence, "control-byte-penalty", -int((controls*40)/length), "control-byte contribution is penalized")
	}
	return score, signals, nil
}

func addXORSignal(signals *[]PlausibilitySignal, max int, name string, weight int, detail string) {
	if len(*signals) >= max {
		return
	}
	*signals = append(*signals, PlausibilitySignal{Name: name, Weight: weight, Detail: bounded(detail, maxCryptoSignalDetail)})
}

func insertXORCandidate(candidates *[]XORCandidate, candidate XORCandidate, capacity int) bool {
	if len(*candidates) < capacity {
		*candidates = append(*candidates, candidate)
	} else {
		worst := (*candidates)[len(*candidates)-1]
		if !xorCandidateBefore(candidate, worst) {
			return false
		}
		(*candidates)[len(*candidates)-1] = candidate
	}
	sort.SliceStable(*candidates, func(left, right int) bool {
		return xorCandidateBefore((*candidates)[left], (*candidates)[right])
	})
	return true
}

func xorCandidateBefore(left, right XORCandidate) bool {
	if left.Score != right.Score {
		return left.Score > right.Score
	}
	return left.Key < right.Key
}

func addXORWarning(result *XORResult, max int, warning string) {
	if len(result.Warnings) >= max {
		return
	}
	result.Warnings = append(result.Warnings, bounded(warning, maxDecodeWarningBytes))
}
