package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestBuildReportAggregatesAndPreservesProvenance(t *testing.T) {
	input, err := NormalizeText(context.Background(), "encoded-source", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	output := []byte("flag{hello}")
	decoded := testDecodedCandidate(input, "base64", output)
	xor := testXORCandidate(input, 0x42, output, 92)
	classicalOutput := []byte("ordinary text")
	classical := testTransformedCandidate(input, "reversal", classicalOutput)
	result, err := BuildReport(context.Background(), ReportRequest{
		Input:     input,
		Decoded:   &DecodeResult{Candidates: []DecodedCandidate{decoded}, OutputBytes: int64(len(output))},
		Classical: &TransformResult{Candidates: []TransformedCandidate{classical}, OutputBytes: int64(len(classicalOutput))},
		XOR:       &XORResult{Candidates: []XORCandidate{xor}, OutputBytes: int64(len(output))},
		Patterns:  []string{`(?i)flag\{[^}\r\n]+\}`},
	}, DefaultInputLimits())
	if err != nil || result.Partial || len(result.Candidates) != 2 {
		t.Fatalf("report=%+v err=%v", result, err)
	}
	if result.OutputBytes != int64(len(output)+len(classicalOutput)) || result.TemporaryBytesUsed != 0 {
		t.Fatalf("accounting=%+v", result)
	}
	flagCandidate := result.Candidates[0]
	if !bytes.Equal(flagCandidate.Output, output) || len(flagCandidate.Provenance) != 2 || len(flagCandidate.FlagMatches) != 1 || flagCandidate.FlagMatches[0].VerificationStatus != core.VerificationUnverified || flagCandidate.FlagMatches[0].Confidence != core.ConfidenceLow {
		t.Fatalf("flag candidate=%+v", flagCandidate)
	}
	if flagCandidate.Method != "base64" || flagCandidate.Provenance[0].Method != "base64" || flagCandidate.Provenance[1].KeyHex != "42" {
		t.Fatalf("provenance=%+v", flagCandidate.Provenance)
	}
	if result.Candidates[1].Method != "reversal" || result.Candidates[1].Stage != 1 {
		t.Fatalf("ranking=%+v", result.Candidates)
	}
	if !bytes.Equal(input.Bytes, []byte("encoded-source")) {
		t.Fatal("report mutated normalized input")
	}
}

func TestBuildReportRankingLimitsAndPartialSources(t *testing.T) {
	input, err := NormalizeText(context.Background(), "source", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	first := testDecodedCandidate(input, "base64", []byte("zulu"))
	second := testDecodedCandidate(input, "hex", []byte("alpha"))
	limits := DefaultInputLimits()
	limits.MaxCandidates = 1
	result, err := BuildReport(context.Background(), ReportRequest{
		Input:    input,
		Decoded:  &DecodeResult{Candidates: []DecodedCandidate{first, second}, OutputBytes: int64(len(first.Output) + len(second.Output)), Partial: true, Warnings: []string{"decoder cap"}},
		Patterns: nil,
	}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 1 || len(result.Warnings) < 2 {
		t.Fatalf("bounded report=%+v err=%v", result, err)
	}
	if result.Candidates[0].Method != "base64" {
		t.Fatalf("expected score-ranked candidate, got=%+v", result.Candidates[0])
	}
	limits = DefaultInputLimits()
	limits.MaxOutputBytes = int64(len(first.Output) - 1)
	result, err = BuildReport(context.Background(), ReportRequest{Input: input, Decoded: &DecodeResult{Candidates: []DecodedCandidate{first}}}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 0 {
		t.Fatalf("output limit=%+v err=%v", result, err)
	}
}

func TestBuildReportRejectsMalformedRequestsAndCandidates(t *testing.T) {
	input, err := NormalizeText(context.Background(), "source", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := BuildReport(context.Background(), ReportRequest{Input: input}, DefaultInputLimits()); err == nil {
		t.Fatal("missing source result unexpectedly accepted")
	}
	if _, err := BuildReport(context.Background(), ReportRequest{Input: input, Patterns: []string{}}, DefaultInputLimits()); err == nil {
		t.Fatal("empty pattern list unexpectedly accepted")
	}
	if _, err := BuildReport(context.Background(), ReportRequest{Input: input, Patterns: []string{"["}, Decoded: &DecodeResult{}}, DefaultInputLimits()); err == nil {
		t.Fatal("invalid pattern unexpectedly accepted")
	}
	malformed := testDecodedCandidate(input, "base64", []byte("hello"))
	malformed.OutputSHA256 = stringsRepeat("0", sha256.Size*2)
	if _, err := BuildReport(context.Background(), ReportRequest{Input: input, Decoded: &DecodeResult{Candidates: []DecodedCandidate{malformed}}}, DefaultInputLimits()); err == nil {
		t.Fatal("mismatched output hash unexpectedly accepted")
	}
	malformed = testDecodedCandidate(input, "base64", []byte("hello"))
	malformed.Stage = 2
	if _, err := BuildReport(context.Background(), ReportRequest{Input: input, Decoded: &DecodeResult{Candidates: []DecodedCandidate{malformed}}}, DefaultInputLimits()); err == nil {
		t.Fatal("stage-two candidate unexpectedly accepted")
	}
}

func TestBuildReportBinaryAndCancellation(t *testing.T) {
	input, err := NormalizeText(context.Background(), "source", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	binary := testDecodedCandidate(input, "hex", []byte{0xff, 0x00})
	result, err := BuildReport(context.Background(), ReportRequest{Input: input, Decoded: &DecodeResult{Candidates: []DecodedCandidate{binary}}, Patterns: []string{`flag\{[^}]+\}`}}, DefaultInputLimits())
	if err != nil || len(result.Candidates) != 1 || result.Candidates[0].UTF8Valid || result.Candidates[0].OutputText != "" || len(result.Candidates[0].FlagMatches) != 0 {
		t.Fatalf("binary report=%+v err=%v", result, err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	result, err = BuildReport(cancelled, ReportRequest{Input: input, Decoded: &DecodeResult{Candidates: []DecodedCandidate{testDecodedCandidate(input, "hex", []byte("hello"))}}}, DefaultInputLimits())
	if err == nil || !result.Partial || len(result.Candidates) != 0 {
		t.Fatalf("cancelled report=%+v err=%v", result, err)
	}
}

func testDecodedCandidate(input NormalizedInput, method string, output []byte) DecodedCandidate {
	digest := sha256.Sum256(output)
	valid := utf8.Valid(output)
	return DecodedCandidate{Hypothesis: method, Stage: 1, SourceSHA256: input.SourceSHA256, Output: output, OutputSHA256: hex.EncodeToString(digest[:]), SizeBytes: int64(len(output)), OutputText: expectedReportText(output, valid), UTF8Valid: valid, VerificationStatus: core.VerificationObserved}
}

func testTransformedCandidate(input NormalizedInput, method string, output []byte) TransformedCandidate {
	base := testDecodedCandidate(input, method, output)
	return TransformedCandidate{Hypothesis: base.Hypothesis, Stage: base.Stage, SourceSHA256: base.SourceSHA256, Output: base.Output, OutputSHA256: base.OutputSHA256, SizeBytes: base.SizeBytes, OutputText: base.OutputText, UTF8Valid: base.UTF8Valid, VerificationStatus: base.VerificationStatus}
}

func testXORCandidate(input NormalizedInput, key byte, output []byte, score int) XORCandidate {
	base := testDecodedCandidate(input, xorHypothesis(key), output)
	return XORCandidate{Key: key, KeyHex: hex.EncodeToString([]byte{key}), Hypothesis: base.Hypothesis, Stage: 1, SourceSHA256: base.SourceSHA256, Output: base.Output, OutputSHA256: base.OutputSHA256, SizeBytes: base.SizeBytes, OutputText: base.OutputText, UTF8Valid: base.UTF8Valid, Score: score, VerificationStatus: core.VerificationHeuristic}
}

func stringsRepeat(value string, count int) string {
	result := ""
	for index := 0; index < count; index++ {
		result += value
	}
	return result
}
