package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"testing"
)

func TestTransformClassicalKnownHypotheses(t *testing.T) {
	tests := []struct {
		name       string
		input      string
		hypothesis string
		want       string
	}{
		{name: "rot13", input: "Hello, World!", hypothesis: classicalROT13, want: "Uryyb, Jbeyq!"},
		{name: "caesar one", input: "AbZz!", hypothesis: "caesar-1", want: "BcAa!"},
		{name: "caesar twenty five", input: "AbZz!", hypothesis: "caesar-25", want: "ZaYy!"},
		{name: "atbash", input: "AbZz!", hypothesis: classicalAtbash, want: "ZyAa!"},
		{name: "morse", input: "... --- ... / .- .-..", hypothesis: classicalMorse, want: "SOS AL"},
		{name: "reversal", input: "héllo", hypothesis: classicalReversal, want: "olléh"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input, err := NormalizeText(context.Background(), test.input, DefaultInputLimits())
			if err != nil {
				t.Fatal(err)
			}
			result, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{test.hypothesis}}, DefaultInputLimits())
			if err != nil || result.Partial || len(result.Candidates) != 1 {
				t.Fatalf("result=%+v err=%v", result, err)
			}
			candidate := result.Candidates[0]
			if string(candidate.Output) != test.want || candidate.OutputText != test.want || !candidate.UTF8Valid {
				t.Fatalf("candidate=%+v", candidate)
			}
			if candidate.Hypothesis != test.hypothesis || candidate.Stage != 1 || candidate.SourceSHA256 != input.SourceSHA256 || candidate.VerificationStatus != "observed" {
				t.Fatalf("provenance=%+v", candidate)
			}
			if candidate.SizeBytes != int64(len(candidate.Output)) || result.OutputBytes != candidate.SizeBytes || result.TemporaryBytesUsed != 0 {
				t.Fatalf("accounting=%+v", result)
			}
		})
	}
}

func TestTransformClassicalOrderDefaultsAndValidation(t *testing.T) {
	input, err := NormalizeText(context.Background(), "Ab", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := Transform(context.Background(), TransformRequest{Input: input, Hypotheses: []string{"caesar-1", "caesar-1", classicalROT13}}, DefaultInputLimits())
	if err != nil || result.Partial || len(result.Candidates) != 2 || result.Candidates[0].Hypothesis != "caesar-1" || result.Candidates[1].Hypothesis != classicalROT13 {
		t.Fatalf("ordered deduplicated result=%+v err=%v", result, err)
	}
	if string(result.Candidates[0].Output) != "Bc" || string(result.Candidates[1].Output) != "No" {
		t.Fatalf("ordered outputs=%q/%q", result.Candidates[0].Output, result.Candidates[1].Output)
	}

	for _, hypothesis := range []string{"caesar", "caesar-0", "caesar-26", "caesar--1", "unknown"} {
		if _, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{hypothesis}}, DefaultInputLimits()); err == nil {
			t.Fatalf("invalid hypothesis %q unexpectedly accepted", hypothesis)
		}
	}
	if _, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{}}, DefaultInputLimits()); err == nil {
		t.Fatal("empty hypothesis list unexpectedly accepted")
	}
}

func TestTransformClassicalMorseNegativeAndEmpty(t *testing.T) {
	for _, value := range []string{"... --- ......", " ...", "... ", "... / / ---", "... -.-.- ---"} {
		input, err := NormalizeText(context.Background(), value, DefaultInputLimits())
		if err != nil {
			t.Fatal(err)
		}
		result, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{classicalMorse}}, DefaultInputLimits())
		if err == nil || !result.Partial || len(result.Candidates) != 0 || len(result.Warnings) != 1 {
			t.Fatalf("Morse %q result=%+v err=%v", value, result, err)
		}
	}
	empty, err := NormalizeText(context.Background(), "", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := TransformClassical(context.Background(), TransformRequest{Input: empty, Hypotheses: []string{classicalROT13}}, DefaultInputLimits())
	if err == nil || result.Partial || len(result.Candidates) != 0 {
		t.Fatalf("empty result=%+v err=%v", result, err)
	}
}

func TestTransformClassicalLimitsBinaryAndNoChain(t *testing.T) {
	input, err := NormalizeText(context.Background(), "uryyb", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{classicalROT13}}, DefaultInputLimits())
	if err != nil || len(result.Candidates) != 1 || string(result.Candidates[0].Output) != "hello" || result.Candidates[0].Stage != 1 {
		t.Fatalf("no-chain result=%+v err=%v", result, err)
	}

	limits := DefaultInputLimits()
	limits.MaxOutputBytes = 2
	result, err = TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{classicalROT13}}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 0 || len(result.Warnings) != 1 {
		t.Fatalf("output limit result=%+v err=%v", result, err)
	}
	limits = DefaultInputLimits()
	limits.MaxCandidates = 1
	result, err = TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{classicalROT13, classicalAtbash}}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 1 || len(result.Warnings) != 1 {
		t.Fatalf("candidate limit result=%+v err=%v", result, err)
	}

	invalid, err := normalizeBytes(context.Background(), []byte{0xff, 0x01, 0xfe}, SourceText, "", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err = TransformClassical(context.Background(), TransformRequest{Input: invalid, Hypotheses: []string{classicalReversal}}, DefaultInputLimits())
	if err != nil || len(result.Candidates) != 1 || result.Candidates[0].UTF8Valid || !bytes.Equal(result.Candidates[0].Output, []byte{0xfe, 0x01, 0xff}) {
		t.Fatalf("binary reversal result=%+v err=%v", result, err)
	}
}

func TestTransformClassicalCancellationAndEvidenceBound(t *testing.T) {
	data := bytes.Repeat([]byte("A"), decodeChunkBytes*16)
	ctx := &cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}
	if _, err := applyLetterShift(ctx, data, 13, DefaultInputLimits().MaxOutputBytes); err != context.Canceled {
		t.Fatalf("expected active transformation cancellation, got %v", err)
	}

	input, err := NormalizeText(context.Background(), "%", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultInputLimits()
	limits.MaxEvidence = 1
	result, err := TransformClassical(context.Background(), TransformRequest{Input: input}, limits)
	if err == nil || !result.Partial || len(result.Warnings) != 1 || len(result.Candidates) == 0 {
		t.Fatalf("evidence bound result=%+v err=%v", result, err)
	}
}

func TestTransformClassicalCorrectiveBoundaries(t *testing.T) {
	for shift := 1; shift <= 25; shift++ {
		hypothesis := "caesar-" + strconv.Itoa(shift)
		output, err := applyClassical(context.Background(), []byte("Az"), hypothesis, DefaultInputLimits().MaxOutputBytes, true)
		if err != nil || string(output) != string([]byte{'A' + byte(shift%26), 'a' + byte((25+shift)%26)}) {
			t.Fatalf("shift %d output=%q err=%v", shift, output, err)
		}
	}
	defaultHypotheses, err := normalizeClassicalHypotheses(nil)
	if err != nil || len(defaultHypotheses) != 29 || defaultHypotheses[0] != classicalROT13 || defaultHypotheses[1] != "caesar-1" || defaultHypotheses[25] != "caesar-25" || defaultHypotheses[26] != classicalAtbash || defaultHypotheses[27] != classicalMorse || defaultHypotheses[28] != classicalReversal {
		t.Fatalf("default hypotheses=%v err=%v", defaultHypotheses, err)
	}
	tooMany := make([]string, maxClassicalHypotheses+1)
	for index := range tooMany {
		tooMany[index] = classicalROT13
	}
	if _, err := normalizeClassicalHypotheses(tooMany); err == nil {
		t.Fatal("overlong hypothesis list unexpectedly accepted")
	}
	if _, err := normalizeClassicalHypotheses([]string{"caesar-123456789"}); err == nil {
		t.Fatal("overlong Caesar hypothesis unexpectedly accepted")
	}

	morseInput, err := NormalizeText(context.Background(), "-..-.", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	morseResult, err := TransformClassical(context.Background(), TransformRequest{Input: morseInput, Hypotheses: []string{classicalMorse}}, DefaultInputLimits())
	if err != nil || len(morseResult.Candidates) != 1 || string(morseResult.Candidates[0].Output) != "/" {
		t.Fatalf("Morse slash result=%+v err=%v", morseResult, err)
	}

	input, err := NormalizeText(context.Background(), "Ab!", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), input.Bytes...)
	result, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{classicalROT13}}, DefaultInputLimits())
	if err != nil || len(result.Candidates) != 1 || !bytes.Equal(input.Bytes, original) {
		t.Fatalf("source preservation result=%+v err=%v", result, err)
	}
	digest := sha256.Sum256(result.Candidates[0].Output)
	if result.Candidates[0].OutputSHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("output hash=%q", result.Candidates[0].OutputSHA256)
	}

	validText := bytes.Repeat([]byte("é"), decodeChunkBytes*2)
	ctx := &cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}
	if _, err := reverseClassical(ctx, validText, DefaultInputLimits().MaxOutputBytes, true); err != context.Canceled {
		t.Fatalf("expected valid-rune reversal cancellation, got %v", err)
	}
}
