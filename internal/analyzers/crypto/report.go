package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxReportPatterns = maxCryptoEvidence
	maxReportMatches  = maxCryptoEvidence
)

// ReportRequest combines zero or more completed one-stage crypto results.
// At least one of Decoded, Classical, or XOR must be supplied.
type ReportRequest struct {
	Input     NormalizedInput
	Decoded   *DecodeResult
	Classical *TransformResult
	XOR       *XORResult
	Patterns  []string
}

// TransformationProvenance identifies one accepted stage that produced an
// output. A report never creates a stage greater than one.
type TransformationProvenance struct {
	Method       string `json:"method"`
	Stage        int    `json:"stage"`
	SourceSHA256 string `json:"source_sha256"`
	OutputSHA256 string `json:"output_sha256"`
	SizeBytes    int64  `json:"size_bytes"`
	KeyHex       string `json:"key_hex,omitempty"`
}

// FlagMatch is a bounded, unverified configured-pattern observation.
type FlagMatch struct {
	Pattern            string                  `json:"pattern"`
	NormalizedValue    string                  `json:"normalized_value"`
	OriginalValue      string                  `json:"original_value"`
	Offset             int64                   `json:"offset"`
	Length             int64                   `json:"length"`
	Confidence         core.Confidence         `json:"confidence"`
	VerificationStatus core.VerificationStatus `json:"verification_status"`
}

// CryptoCandidate is the unified, bounded report representation. Output is
// retained for later in-process stages and intentionally excluded from JSON.
type CryptoCandidate struct {
	Method             string                     `json:"method"`
	Stage              int                        `json:"stage"`
	SourceSHA256       string                     `json:"source_sha256"`
	Output             []byte                     `json:"-"`
	OutputSHA256       string                     `json:"output_sha256"`
	SizeBytes          int64                      `json:"size_bytes"`
	OutputText         string                     `json:"output_text,omitempty"`
	UTF8Valid          bool                       `json:"utf8_valid"`
	Score              int                        `json:"score"`
	Signals            []PlausibilitySignal       `json:"signals,omitempty"`
	VerificationStatus core.VerificationStatus    `json:"verification_status"`
	Provenance         []TransformationProvenance `json:"provenance"`
	FlagMatches        []FlagMatch                `json:"flag_matches,omitempty"`
}

// CryptoReport is a bounded, in-process report over accepted one-stage
// candidates. TemporaryBytesUsed is always zero for this unit.
type CryptoReport struct {
	Candidates         []CryptoCandidate `json:"candidates,omitempty"`
	OutputBytes        int64             `json:"output_bytes"`
	TemporaryBytesUsed int64             `json:"temporary_bytes_used"`
	Partial            bool              `json:"partial,omitempty"`
	Warnings           []string          `json:"warnings,omitempty"`
}

type reportPattern struct {
	text string
	re   *regexp.Regexp
}

type reportCandidate struct {
	method       string
	stage        int
	sourceHash   string
	output       []byte
	outputHash   string
	size         int64
	text         string
	utf8Valid    bool
	score        int
	signals      []PlausibilitySignal
	verification core.VerificationStatus
	provenance   []TransformationProvenance
	flags        []FlagMatch
}

// BuildReport validates, deduplicates, ranks, and reports accepted crypto
// candidates. It performs no transformation itself.
func BuildReport(ctx context.Context, request ReportRequest, limits InputLimits) (CryptoReport, error) {
	var result CryptoReport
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
		return result, invalidInput("crypto report input is empty", nil)
	}
	if request.Decoded == nil && request.Classical == nil && request.XOR == nil {
		return result, invalidInput("at least one crypto result is required", nil)
	}
	patterns, err := normalizeReportPatterns(request.Patterns)
	if err != nil {
		return result, err
	}

	merged := make(map[string]*reportCandidate)
	if request.Decoded != nil {
		if err := collectDecodedReportCandidates(ctx, request.Input, *request.Decoded, limits, merged, &result); err != nil {
			return result, err
		}
	}
	if request.Classical != nil {
		if err := collectClassicalReportCandidates(ctx, request.Input, *request.Classical, limits, merged, &result); err != nil {
			return result, err
		}
	}
	if request.XOR != nil {
		if err := collectXORReportCandidates(ctx, request.Input, *request.XOR, limits, merged, &result); err != nil {
			return result, err
		}
	}
	if len(merged) == 0 {
		result.Partial = true
		return result, partialError("no crypto candidate could be reported", nil)
	}

	candidates := make([]*reportCandidate, 0, len(merged))
	for _, candidate := range merged {
		if err := checkDecodeContext(ctx); err != nil {
			result.Partial = true
			return result, cancellationError(err)
		}
		if len(candidate.provenance) > limits.MaxEvidence {
			result.Partial = true
			addReportWarning(&result, limits.MaxEvidence, "crypto provenance evidence limit reached")
			candidate.provenance = candidate.provenance[:limits.MaxEvidence]
		}
		if err := matchReportPatterns(ctx, candidate, patterns, limits.MaxEvidence, &result); err != nil {
			return result, err
		}
		candidates = append(candidates, candidate)
	}
	sort.SliceStable(candidates, func(left, right int) bool {
		return reportCandidateBefore(candidates[left], candidates[right])
	})

	for _, candidate := range candidates {
		if err := checkDecodeContext(ctx); err != nil {
			result.Partial = true
			return result, cancellationError(err)
		}
		if len(result.Candidates) >= limits.MaxCandidates || result.OutputBytes > limits.MaxOutputBytes-candidate.size {
			result.Partial = true
			addReportWarning(&result, limits.MaxEvidence, "crypto report candidate or output limit reached")
			continue
		}
		copyOutput := append([]byte(nil), candidate.output...)
		result.Candidates = append(result.Candidates, CryptoCandidate{
			Method:             candidate.method,
			Stage:              candidate.stage,
			SourceSHA256:       candidate.sourceHash,
			Output:             copyOutput,
			OutputSHA256:       candidate.outputHash,
			SizeBytes:          candidate.size,
			OutputText:         candidate.text,
			UTF8Valid:          candidate.utf8Valid,
			Score:              candidate.score,
			Signals:            append([]PlausibilitySignal(nil), candidate.signals...),
			VerificationStatus: candidate.verification,
			Provenance:         append([]TransformationProvenance(nil), candidate.provenance...),
			FlagMatches:        append([]FlagMatch(nil), candidate.flags...),
		})
		result.OutputBytes += candidate.size
	}
	if len(result.Candidates) == 0 {
		result.Partial = true
		return result, partialError("no crypto candidate could be retained", nil)
	}
	if err := checkDecodeContext(ctx); err != nil {
		result.Partial = true
		return result, cancellationError(err)
	}
	if result.Partial {
		return result, partialError("crypto report was bounded", nil)
	}
	return result, nil
}

// RankReport is a concise alias for BuildReport.
func RankReport(ctx context.Context, request ReportRequest, limits InputLimits) (CryptoReport, error) {
	return BuildReport(ctx, request, limits)
}

func normalizeReportPatterns(requested []string) ([]reportPattern, error) {
	if requested == nil {
		return nil, nil
	}
	if len(requested) == 0 {
		return nil, invalidInput("at least one crypto flag pattern is required", nil)
	}
	if len(requested) > maxReportPatterns {
		return nil, invalidInput("too many crypto flag patterns", nil)
	}
	patterns := make([]reportPattern, 0, len(requested))
	for _, pattern := range requested {
		if pattern == "" || len(pattern) > maxCryptoSignalDetail {
			return nil, invalidInput("a crypto flag pattern is empty or too large", nil)
		}
		re, err := regexp.Compile(pattern)
		if err != nil {
			return nil, invalidInput("a crypto flag pattern is invalid", err)
		}
		patterns = append(patterns, reportPattern{text: pattern, re: re})
	}
	return patterns, nil
}

func collectDecodedReportCandidates(ctx context.Context, input NormalizedInput, source DecodeResult, limits InputLimits, merged map[string]*reportCandidate, result *CryptoReport) error {
	if err := validateReportSourceResult(ctx, input, source.OutputBytes, source.TemporaryBytesUsed, source.Partial, source.Warnings, len(source.Candidates), limits, result); err != nil {
		return err
	}
	for _, candidate := range source.Candidates {
		if err := checkDecodeContext(ctx); err != nil {
			result.Partial = true
			return cancellationError(err)
		}
		common, err := validateReportCandidate(ctx, input, candidate.SourceSHA256, candidate.Output, candidate.OutputSHA256, candidate.SizeBytes, candidate.OutputText, candidate.UTF8Valid, candidate.Stage, candidate.VerificationStatus, limits)
		if err != nil {
			return err
		}
		score, signals, err := scoreXOROutput(ctx, candidate.Output, limits.MaxEvidence)
		if err != nil {
			result.Partial = true
			return cancellationError(err)
		}
		common.score, common.signals = score, signals
		if err := mergeReportCandidate(merged, common, candidate.Hypothesis, ""); err != nil {
			return err
		}
	}
	return nil
}

func collectClassicalReportCandidates(ctx context.Context, input NormalizedInput, source TransformResult, limits InputLimits, merged map[string]*reportCandidate, result *CryptoReport) error {
	if err := validateReportSourceResult(ctx, input, source.OutputBytes, source.TemporaryBytesUsed, source.Partial, source.Warnings, len(source.Candidates), limits, result); err != nil {
		return err
	}
	for _, candidate := range source.Candidates {
		if err := checkDecodeContext(ctx); err != nil {
			result.Partial = true
			return cancellationError(err)
		}
		common, err := validateReportCandidate(ctx, input, candidate.SourceSHA256, candidate.Output, candidate.OutputSHA256, candidate.SizeBytes, candidate.OutputText, candidate.UTF8Valid, candidate.Stage, candidate.VerificationStatus, limits)
		if err != nil {
			return err
		}
		score, signals, err := scoreXOROutput(ctx, candidate.Output, limits.MaxEvidence)
		if err != nil {
			result.Partial = true
			return cancellationError(err)
		}
		common.score, common.signals = score, signals
		if err := mergeReportCandidate(merged, common, candidate.Hypothesis, ""); err != nil {
			return err
		}
	}
	return nil
}

func collectXORReportCandidates(ctx context.Context, input NormalizedInput, source XORResult, limits InputLimits, merged map[string]*reportCandidate, result *CryptoReport) error {
	if err := validateReportSourceResult(ctx, input, source.OutputBytes, source.TemporaryBytesUsed, source.Partial, source.Warnings, len(source.Candidates), limits, result); err != nil {
		return err
	}
	for _, candidate := range source.Candidates {
		if err := checkDecodeContext(ctx); err != nil {
			result.Partial = true
			return cancellationError(err)
		}
		common, err := validateReportCandidate(ctx, input, candidate.SourceSHA256, candidate.Output, candidate.OutputSHA256, candidate.SizeBytes, candidate.OutputText, candidate.UTF8Valid, candidate.Stage, candidate.VerificationStatus, limits)
		if err != nil {
			return err
		}
		if candidate.Score < 0 || candidate.Score > 100 {
			return invalidInput("XOR candidate score is outside 0..100", nil)
		}
		if len(candidate.KeyHex) != 2 || candidate.KeyHex != strings.ToLower(candidate.KeyHex) {
			return invalidInput("XOR candidate key is not canonical hexadecimal", nil)
		}
		key, err := hex.DecodeString(candidate.KeyHex)
		if err != nil || len(key) != 1 {
			return invalidInput("XOR candidate key is invalid", err)
		}
		if candidate.Hypothesis != xorHypothesis(key[0]) {
			return invalidInput("XOR candidate hypothesis does not match its key", nil)
		}
		common.score = candidate.Score
		common.signals = append([]PlausibilitySignal(nil), candidate.Signals...)
		if len(common.signals) > limits.MaxEvidence {
			result.Partial = true
			addReportWarning(result, limits.MaxEvidence, "crypto score evidence limit reached")
			common.signals = common.signals[:limits.MaxEvidence]
		}
		for _, signal := range common.signals {
			if signal.Name == "" || len(signal.Name) > maxCryptoSignalDetail || len(signal.Detail) > maxCryptoSignalDetail {
				return invalidInput("XOR candidate signal is unbounded", nil)
			}
		}
		if err := mergeReportCandidate(merged, common, candidate.Hypothesis, candidate.KeyHex); err != nil {
			return err
		}
	}
	return nil
}

func validateReportSourceResult(ctx context.Context, input NormalizedInput, outputBytes, temporaryBytes int64, partial bool, warnings []string, candidateCount int, limits InputLimits, result *CryptoReport) error {
	if outputBytes < 0 || outputBytes > maxCryptoOutputBytes || temporaryBytes < 0 || temporaryBytes > maxCryptoTemporaryBytes {
		return invalidInput("crypto source result exceeds its accounting limits", nil)
	}
	if candidateCount > maxCryptoCandidates {
		return invalidInput("crypto source result exceeds the candidate ceiling", nil)
	}
	if len(warnings) > limits.MaxEvidence {
		return invalidInput("crypto source result warnings exceed the evidence limit", nil)
	}
	if partial {
		result.Partial = true
	}
	for _, warning := range warnings {
		if warning == "" || len(warning) > maxDecodeWarningBytes {
			return invalidInput("crypto source warning is unbounded", nil)
		}
		addReportWarning(result, limits.MaxEvidence, warning)
	}
	if err := checkDecodeContext(ctx); err != nil {
		result.Partial = true
		return cancellationError(err)
	}
	_ = input
	return nil
}

func validateReportCandidate(ctx context.Context, input NormalizedInput, sourceHash string, output []byte, outputHash string, size int64, text string, validUTF8 bool, stage int, status core.VerificationStatus, limits InputLimits) (reportCandidate, error) {
	var candidate reportCandidate
	if sourceHash != input.SourceSHA256 {
		return candidate, invalidInput("crypto candidate source identity does not match the report input", nil)
	}
	if stage != 1 {
		return candidate, invalidInput("crypto candidate stage is outside the one-stage report boundary", nil)
	}
	if len(output) == 0 || int64(len(output)) > maxCryptoOutputBytes || size != int64(len(output)) {
		return candidate, invalidInput("crypto candidate output size is invalid", nil)
	}
	if len(outputHash) != sha256.Size*2 || !lowerHexString(outputHash) {
		return candidate, invalidInput("crypto candidate output identity is not canonical", nil)
	}
	digest, err := hashDecodeBytesContext(ctx, output)
	if err != nil {
		return candidate, cancellationError(err)
	}
	if outputHash != hex.EncodeToString(digest[:]) {
		return candidate, invalidInput("crypto candidate output identity does not match bytes", nil)
	}
	actualUTF8, err := utf8ValidDecodeContext(ctx, output)
	if err != nil {
		return candidate, cancellationError(err)
	}
	if actualUTF8 != validUTF8 || len(text) > maxCryptoSignalDetail || text != expectedReportText(output, actualUTF8) {
		return candidate, invalidInput("crypto candidate text view is invalid", nil)
	}
	if !core.IsKnownVerificationStatus(status) {
		return candidate, invalidInput("crypto candidate verification status is unknown", nil)
	}
	return reportCandidate{stage: stage, sourceHash: sourceHash, output: output, outputHash: outputHash, size: size, text: text, utf8Valid: actualUTF8, verification: status}, nil
}

func expectedReportText(output []byte, validUTF8 bool) string {
	if !validUTF8 {
		return ""
	}
	return boundedUTF8String(output, maxDecodeWarningBytes)
}

func mergeReportCandidate(merged map[string]*reportCandidate, candidate reportCandidate, method, keyHex string) error {
	if method == "" || len(method) > maxCryptoSignalDetail {
		return invalidInput("crypto candidate method is empty or unbounded", nil)
	}
	candidate.method = bounded(method, maxCryptoSignalDetail)
	candidate.provenance = []TransformationProvenance{{Method: candidate.method, Stage: candidate.stage, SourceSHA256: candidate.sourceHash, OutputSHA256: candidate.outputHash, SizeBytes: candidate.size, KeyHex: keyHex}}
	current, exists := merged[candidate.outputHash]
	if !exists {
		merged[candidate.outputHash] = &candidate
		return nil
	}
	if !bytes.Equal(current.output, candidate.output) {
		return invalidInput("crypto output hash collision detected", nil)
	}
	for _, provenance := range candidate.provenance {
		duplicate := false
		for _, existing := range current.provenance {
			if existing == provenance {
				duplicate = true
				break
			}
		}
		if !duplicate {
			current.provenance = append(current.provenance, provenance)
		}
	}
	if candidate.score > current.score || candidate.score == current.score && candidate.method < current.method {
		current.method, current.score, current.signals, current.verification = candidate.method, candidate.score, candidate.signals, candidate.verification
	}
	if candidate.utf8Valid {
		current.utf8Valid = true
		current.text = candidate.text
	}
	sort.SliceStable(current.provenance, func(left, right int) bool {
		return provenanceBefore(current.provenance[left], current.provenance[right])
	})
	return nil
}

func provenanceBefore(left, right TransformationProvenance) bool {
	if left.Method != right.Method {
		return left.Method < right.Method
	}
	if left.KeyHex != right.KeyHex {
		return left.KeyHex < right.KeyHex
	}
	if left.Stage != right.Stage {
		return left.Stage < right.Stage
	}
	return left.OutputSHA256 < right.OutputSHA256
}

func matchReportPatterns(ctx context.Context, candidate *reportCandidate, patterns []reportPattern, maxEvidence int, result *CryptoReport) error {
	if len(patterns) == 0 || !candidate.utf8Valid {
		return nil
	}
	for _, pattern := range patterns {
		if err := checkDecodeContext(ctx); err != nil {
			result.Partial = true
			return cancellationError(err)
		}
		matches := pattern.re.FindAllIndex(candidate.output, maxReportMatches+1)
		if len(matches) > maxReportMatches {
			result.Partial = true
			addReportWarning(result, maxEvidence, "crypto flag-match evidence limit reached")
			matches = matches[:maxReportMatches]
		}
		for _, match := range matches {
			if len(candidate.flags) >= maxEvidence || len(candidate.flags) >= maxReportMatches {
				result.Partial = true
				addReportWarning(result, maxEvidence, "crypto flag-match evidence limit reached")
				return nil
			}
			if len(match) != 2 || match[1] <= match[0] {
				continue
			}
			value := candidate.output[match[0]:match[1]]
			normalized := strings.ToLower(strings.TrimSpace(string(value)))
			if normalized == "" {
				continue
			}
			candidate.flags = append(candidate.flags, FlagMatch{
				Pattern:            pattern.text,
				NormalizedValue:    boundedUTF8String([]byte(normalized), maxCryptoSignalDetail),
				OriginalValue:      boundedUTF8String(value, maxCryptoSignalDetail),
				Offset:             int64(match[0]),
				Length:             int64(match[1] - match[0]),
				Confidence:         core.ConfidenceLow,
				VerificationStatus: core.VerificationUnverified,
			})
		}
	}
	return nil
}

func reportCandidateBefore(left, right *reportCandidate) bool {
	if len(left.flags) != len(right.flags) {
		return len(left.flags) > len(right.flags)
	}
	if left.score != right.score {
		return left.score > right.score
	}
	if left.utf8Valid != right.utf8Valid {
		return left.utf8Valid
	}
	if left.method != right.method {
		return left.method < right.method
	}
	if left.outputHash != right.outputHash {
		return left.outputHash < right.outputHash
	}
	return reportProvenanceKey(left.provenance) < reportProvenanceKey(right.provenance)
}

func reportProvenanceKey(provenance []TransformationProvenance) string {
	if len(provenance) == 0 {
		return ""
	}
	return provenance[0].Method + ":" + provenance[0].KeyHex
}

func addReportWarning(result *CryptoReport, max int, warning string) {
	if len(result.Warnings) >= max {
		return
	}
	result.Warnings = append(result.Warnings, bounded(warning, maxDecodeWarningBytes))
}
