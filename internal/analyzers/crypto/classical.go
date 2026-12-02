package crypto

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	classicalROT13              = "rot13"
	classicalAtbash             = "atbash"
	classicalMorse              = "morse"
	classicalReversal           = "reversal"
	classicalCaesar             = "caesar-"
	maxClassicalHypotheses      = maxCryptoCandidates
	maxMorseTokenBytes          = 8
	maxClassicalHypothesisBytes = len(classicalCaesar) + 2
)

var defaultClassicalHypotheses = buildDefaultClassicalHypotheses()

// TransformRequest describes one bounded, one-stage classical transformation
// operation. Input must be the immutable NormalizedInput returned by P06-U001.
type TransformRequest struct {
	Input      NormalizedInput
	Hypotheses []string
}

// TransformedCandidate is a bounded derived value. Output is kept for later
// in-process analyzer stages and intentionally excluded from JSON.
type TransformedCandidate struct {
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

// TransformResult contains only bounded candidates and bounded diagnostics.
// TemporaryBytesUsed is always zero because this unit has no disk operation.
type TransformResult struct {
	Candidates         []TransformedCandidate `json:"candidates,omitempty"`
	OutputBytes        int64                  `json:"output_bytes"`
	TemporaryBytesUsed int64                  `json:"temporary_bytes_used"`
	Partial            bool                   `json:"partial,omitempty"`
	Warnings           []string               `json:"warnings,omitempty"`
}

// TransformClassical performs strict, deterministic, one-stage classical
// transformations. A nil hypothesis list uses the stable documented order.
func TransformClassical(ctx context.Context, request TransformRequest, limits InputLimits) (TransformResult, error) {
	var result TransformResult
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
		return result, invalidInput("classical transformation input is empty", nil)
	}
	actualUTF8, err := utf8ValidDecodeContext(ctx, request.Input.Bytes)
	if err != nil {
		result.Partial = true
		return result, cancellationError(err)
	}
	hypotheses, err := normalizeClassicalHypotheses(request.Hypotheses)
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
			addClassicalWarning(&result, limits.MaxEvidence, "crypto candidate limit reached")
			return result, partialError("crypto classical candidate limit reached", nil)
		}
		remaining := limits.MaxOutputBytes - result.OutputBytes
		if remaining <= 0 {
			result.Partial = true
			addClassicalWarning(&result, limits.MaxEvidence, "crypto transformed output limit reached")
			return result, partialError("crypto transformed output limit reached", nil)
		}

		output, transformErr := applyClassical(ctx, request.Input.Bytes, hypothesis, remaining, actualUTF8)
		if transformErr != nil {
			if isDecodeCancellation(transformErr) {
				result.Partial = true
				return result, cancellationError(transformErr)
			}
			result.Partial = true
			addClassicalWarning(&result, limits.MaxEvidence, fmt.Sprintf("%s: %s", hypothesis, bounded(transformErr.Error(), maxDecodeWarningBytes)))
			if index == len(hypotheses)-1 && len(result.Candidates) == 0 {
				return result, partialError("no requested classical hypothesis transformed successfully", nil)
			}
			continue
		}
		if int64(len(output)) > remaining {
			result.Partial = true
			addClassicalWarning(&result, limits.MaxEvidence, "crypto transformed output limit reached")
			return result, partialError("crypto transformed output limit reached", nil)
		}
		decoded, candidateErr := makeDecodedCandidate(ctx, request.Input.SourceSHA256, hypothesis, output)
		if candidateErr != nil {
			if isDecodeCancellation(candidateErr) {
				result.Partial = true
				return result, cancellationError(candidateErr)
			}
			result.Partial = true
			addClassicalWarning(&result, limits.MaxEvidence, "transformed candidate could not be recorded")
			return result, partialError("transformed candidate could not be recorded", candidateErr)
		}
		result.OutputBytes += int64(len(output))
		result.Candidates = append(result.Candidates, TransformedCandidate{
			Hypothesis:         decoded.Hypothesis,
			Stage:              decoded.Stage,
			SourceSHA256:       decoded.SourceSHA256,
			Output:             decoded.Output,
			OutputSHA256:       decoded.OutputSHA256,
			SizeBytes:          decoded.SizeBytes,
			OutputText:         decoded.OutputText,
			UTF8Valid:          decoded.UTF8Valid,
			VerificationStatus: decoded.VerificationStatus,
		})
	}

	if err := checkDecodeContext(ctx); err != nil {
		result.Partial = true
		return result, cancellationError(err)
	}
	if len(result.Candidates) == 0 {
		result.Partial = true
		return result, partialError("no requested classical hypothesis transformed successfully", nil)
	}
	if len(result.Warnings) > 0 {
		result.Partial = true
		return result, partialError("one or more classical hypotheses were not transformed", nil)
	}
	return result, nil
}

func addClassicalWarning(result *TransformResult, max int, warning string) {
	if len(result.Warnings) >= max {
		return
	}
	result.Warnings = append(result.Warnings, bounded(warning, maxDecodeWarningBytes))
}

// Transform is a concise alias for TransformClassical.
func Transform(ctx context.Context, request TransformRequest, limits InputLimits) (TransformResult, error) {
	return TransformClassical(ctx, request, limits)
}

func buildDefaultClassicalHypotheses() []string {
	result := []string{classicalROT13}
	for shift := 1; shift <= 25; shift++ {
		result = append(result, classicalCaesar+strconv.Itoa(shift))
	}
	return append(result, classicalAtbash, classicalMorse, classicalReversal)
}

func normalizeClassicalHypotheses(requested []string) ([]string, error) {
	if requested == nil {
		return append([]string(nil), defaultClassicalHypotheses...), nil
	}
	if len(requested) > maxClassicalHypotheses {
		return nil, invalidInput("too many classical hypotheses", nil)
	}
	seen := make(map[string]struct{}, len(requested))
	result := make([]string, 0, len(requested))
	for _, hypothesis := range requested {
		if _, exists := seen[hypothesis]; exists {
			continue
		}
		if !validClassicalHypothesis(hypothesis) {
			return nil, invalidInput("unsupported classical hypothesis", nil)
		}
		seen[hypothesis] = struct{}{}
		result = append(result, hypothesis)
	}
	if len(result) == 0 {
		return nil, invalidInput("at least one classical hypothesis is required", nil)
	}
	return result, nil
}

func validClassicalHypothesis(hypothesis string) bool {
	if len(hypothesis) > maxClassicalHypothesisBytes {
		return false
	}
	switch hypothesis {
	case classicalROT13, classicalAtbash, classicalMorse, classicalReversal:
		return true
	}
	if !strings.HasPrefix(hypothesis, classicalCaesar) {
		return false
	}
	shift, err := strconv.Atoi(strings.TrimPrefix(hypothesis, classicalCaesar))
	return err == nil && shift >= 1 && shift <= 25 && hypothesis == classicalCaesar+strconv.Itoa(shift)
}

func applyClassical(ctx context.Context, input []byte, hypothesis string, maxOutput int64, inputUTF8 bool) ([]byte, error) {
	if err := checkDecodeContext(ctx); err != nil {
		return nil, err
	}
	switch hypothesis {
	case classicalROT13:
		return applyLetterShift(ctx, input, 13, maxOutput)
	case classicalAtbash:
		return applyAtbash(ctx, input, maxOutput)
	case classicalMorse:
		return decodeMorse(ctx, input, maxOutput)
	case classicalReversal:
		return reverseClassical(ctx, input, maxOutput, inputUTF8)
	default:
		if strings.HasPrefix(hypothesis, classicalCaesar) {
			shift, _ := strconv.Atoi(strings.TrimPrefix(hypothesis, classicalCaesar))
			return applyLetterShift(ctx, input, shift, maxOutput)
		}
		return nil, fmt.Errorf("unsupported classical hypothesis")
	}
}

func applyLetterShift(ctx context.Context, input []byte, shift int, maxOutput int64) ([]byte, error) {
	if int64(len(input)) > maxOutput {
		return nil, fmt.Errorf("transformed output exceeds the configured limit")
	}
	output := append([]byte(nil), input...)
	for index, value := range output {
		if index%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		switch {
		case value >= 'A' && value <= 'Z':
			output[index] = 'A' + byte((int(value-'A')+shift)%26)
		case value >= 'a' && value <= 'z':
			output[index] = 'a' + byte((int(value-'a')+shift)%26)
		}
	}
	return output, checkDecodeContext(ctx)
}

func applyAtbash(ctx context.Context, input []byte, maxOutput int64) ([]byte, error) {
	if int64(len(input)) > maxOutput {
		return nil, fmt.Errorf("transformed output exceeds the configured limit")
	}
	output := append([]byte(nil), input...)
	for index, value := range output {
		if index%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		switch {
		case value >= 'A' && value <= 'Z':
			output[index] = 'Z' - (value - 'A')
		case value >= 'a' && value <= 'z':
			output[index] = 'z' - (value - 'a')
		}
	}
	return output, checkDecodeContext(ctx)
}

func reverseClassical(ctx context.Context, input []byte, maxOutput int64, inputUTF8 bool) ([]byte, error) {
	if int64(len(input)) > maxOutput {
		return nil, fmt.Errorf("transformed output exceeds the configured limit")
	}
	output := append([]byte(nil), input...)
	if !inputUTF8 {
		for left, right := 0, len(output)-1; left < right; left, right = left+1, right-1 {
			if left%decodeChunkBytes == 0 {
				if err := checkDecodeContext(ctx); err != nil {
					return nil, err
				}
			}
			output[left], output[right] = output[right], output[left]
		}
		return output, checkDecodeContext(ctx)
	}
	for offset := 0; offset < len(input); {
		if err := checkDecodeContext(ctx); err != nil {
			return nil, err
		}
		_, size := utf8.DecodeRune(input[offset:])
		if size == 0 || input[offset] >= utf8.RuneSelf && size == 1 {
			return nil, fmt.Errorf("input UTF-8 validity changed during transformation")
		}
		offset += size
	}
	for left, right := 0, len(input)-1; left < right; left, right = left+1, right-1 {
		if left%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		output[left], output[right] = output[right], output[left]
	}
	for sourceOffset := 0; sourceOffset < len(input); {
		if sourceOffset%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		_, size := utf8.DecodeRune(input[sourceOffset:])
		outputOffset := len(input) - sourceOffset - size
		for left, right := outputOffset, outputOffset+size-1; left < right; left, right = left+1, right-1 {
			output[left], output[right] = output[right], output[left]
		}
		sourceOffset += size
	}
	return output, checkDecodeContext(ctx)
}

var classicalMorseTable = map[string]byte{
	".-": 'A', "-...": 'B', "-.-.": 'C', "-..": 'D', ".": 'E', "..-.": 'F', "--.": 'G', "....": 'H', "..": 'I', ".---": 'J', "-.-": 'K', ".-..": 'L', "--": 'M', "-.": 'N', "---": 'O', ".--.": 'P', "--.-": 'Q', ".-.": 'R', "...": 'S', "-": 'T', "..-": 'U', "...-": 'V', ".--": 'W', "-..-": 'X', "-.--": 'Y', "--..": 'Z',
	"-----": '0', ".----": '1', "..---": '2', "...--": '3', "....-": '4', ".....": '5', "-....": '6', "--...": '7', "---..": '8', "----.": '9',
	".-.-.-": '.', "--..--": ',', "..--..": '?', ".----.": '\'', "-.-.--": '!', "-.--.": '(', "-.--.-": ')', ".-...": '&', "---...": ':', "-.-.-.": ';', "-...-": '=', ".-.-.": '+', "-....-": '-', "..--.-": '_', ".-..-.": '"', "...-..-": '$', ".--.-.": '@',
	"-..-.": '/',
}

func decodeMorse(ctx context.Context, input []byte, maxOutput int64) ([]byte, error) {
	if len(input) == 0 {
		return nil, fmt.Errorf("empty Morse input")
	}
	output := make([]byte, 0, minInt64(maxOutput, int64(len(input))))
	tokenStart := -1
	seenToken := false
	lastWasWordBoundary := false
	for index, value := range input {
		if index%decodeChunkBytes == 0 {
			if err := checkDecodeContext(ctx); err != nil {
				return nil, err
			}
		}
		if isASCIIWhitespace(value) {
			if tokenStart < 0 {
				if !seenToken {
					return nil, fmt.Errorf("Morse input has a leading separator")
				}
				continue
			}
			var err error
			output, lastWasWordBoundary, err = appendMorseToken(output, input[tokenStart:index], maxOutput, lastWasWordBoundary)
			if err != nil {
				return nil, err
			}
			seenToken = true
			tokenStart = -1
			continue
		}
		if tokenStart < 0 {
			tokenStart = index
		}
		if index-tokenStart+1 > maxMorseTokenBytes {
			return nil, fmt.Errorf("Morse token is too long")
		}
	}
	if tokenStart < 0 {
		return nil, fmt.Errorf("Morse input has a trailing separator")
	}
	var err error
	output, lastWasWordBoundary, err = appendMorseToken(output, input[tokenStart:], maxOutput, lastWasWordBoundary)
	if err != nil {
		return nil, err
	}
	if lastWasWordBoundary {
		return nil, fmt.Errorf("Morse input has a trailing word boundary")
	}
	return output, checkDecodeContext(ctx)
}

func appendMorseToken(output []byte, token []byte, maxOutput int64, lastWasWordBoundary bool) ([]byte, bool, error) {
	if len(token) == 0 {
		return nil, false, fmt.Errorf("Morse input has an empty token")
	}
	if len(token) == 1 && token[0] == '/' {
		if len(output) == 0 || lastWasWordBoundary {
			return nil, false, fmt.Errorf("Morse word boundary is misplaced")
		}
		if int64(len(output)) >= maxOutput {
			return nil, false, fmt.Errorf("transformed output exceeds the configured limit")
		}
		return append(output, ' '), true, nil
	}
	if token[0] == '/' {
		return nil, false, fmt.Errorf("Morse word boundary must be a complete token")
	}
	value, ok := classicalMorseTable[string(token)]
	if !ok {
		return nil, false, fmt.Errorf("unknown Morse token")
	}
	if int64(len(output)) >= maxOutput {
		return nil, false, fmt.Errorf("transformed output exceeds the configured limit")
	}
	return append(output, value), false, nil
}
