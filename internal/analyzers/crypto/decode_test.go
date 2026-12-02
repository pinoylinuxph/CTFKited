package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestDecodeSupportedHypotheses(t *testing.T) {
	tests := []struct {
		name       string
		encoded    string
		hypothesis string
		want       string
	}{
		{name: "base64", encoded: "SGVsbG8=", hypothesis: decodeBase64, want: "Hello"},
		{name: "base64url", encoded: "SGVsbG8tXw", hypothesis: decodeBase64URL, want: "Hello-_"},
		{name: "base32", encoded: "JBSWY3DP", hypothesis: decodeBase32, want: "Hello"},
		{name: "hex", encoded: "48656c6c6f", hypothesis: decodeHex, want: "Hello"},
		{name: "binary", encoded: "01001000 01101001", hypothesis: decodeBinaryASCII, want: "Hi"},
		{name: "url", encoded: "Hello%20world%21", hypothesis: decodeURL, want: "Hello world!"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input, err := NormalizeText(context.Background(), test.encoded, DefaultInputLimits())
			if err != nil {
				t.Fatalf("normalize: %v", err)
			}
			result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{test.hypothesis}}, DefaultInputLimits())
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if result.Partial || len(result.Warnings) != 0 || len(result.Candidates) != 1 {
				t.Fatalf("unexpected result: %+v", result)
			}
			candidate := result.Candidates[0]
			if string(candidate.Output) != test.want || candidate.OutputText != test.want || !candidate.UTF8Valid {
				t.Fatalf("candidate output: %+v", candidate)
			}
			if candidate.Hypothesis != test.hypothesis || candidate.Stage != 1 || candidate.SourceSHA256 != input.SourceSHA256 || candidate.VerificationStatus != core.VerificationObserved {
				t.Fatalf("candidate provenance: %+v", candidate)
			}
			if candidate.SizeBytes != int64(len(candidate.Output)) || result.OutputBytes != candidate.SizeBytes || result.TemporaryBytesUsed != 0 {
				t.Fatalf("candidate accounting: %+v", result)
			}
			digest := sha256.Sum256(candidate.Output)
			if candidate.OutputSHA256 != fmt.Sprintf("%x", digest[:]) {
				t.Fatalf("output hash: %q", candidate.OutputSHA256)
			}
		})
	}
}

func TestDecodeStrictValidationAndHypothesisOrder(t *testing.T) {
	cases := []struct {
		name       string
		encoded    string
		hypothesis string
	}{
		{name: "base64 interior padding", encoded: "SG=VsbG8=", hypothesis: decodeBase64},
		{name: "base64 invalid trailing bits", encoded: "Zh==", hypothesis: decodeBase64},
		{name: "base64url standard alphabet", encoded: "SGVsbG8+", hypothesis: decodeBase64URL},
		{name: "base32 lowercase", encoded: "jbswy3dp", hypothesis: decodeBase32},
		{name: "base32 invalid padding count", encoded: "JBSWY3D=", hypothesis: decodeBase32},
		{name: "base32 non-zero trailing bits", encoded: "MZ======", hypothesis: decodeBase32},
		{name: "hex embedded whitespace", encoded: "48 65", hypothesis: decodeHex},
		{name: "binary short group", encoded: "0101", hypothesis: decodeBinaryASCII},
		{name: "url malformed escape", encoded: "hello%2", hypothesis: decodeURL},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			input, err := NormalizeText(context.Background(), test.encoded, DefaultInputLimits())
			if err != nil {
				t.Fatalf("normalize: %v", err)
			}
			result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{test.hypothesis}}, DefaultInputLimits())
			if err == nil || len(result.Candidates) != 0 || !result.Partial || len(result.Warnings) != 1 {
				t.Fatalf("expected bounded malformed result, got result=%+v err=%v", result, err)
			}
		})
	}

	input, err := NormalizeText(context.Background(), "SGVsbG8=", DefaultInputLimits())
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64, decodeBase64, decodeHex}}, DefaultInputLimits())
	if err == nil || len(result.Candidates) != 1 || result.Candidates[0].Hypothesis != decodeBase64 || len(result.Warnings) != 1 {
		t.Fatalf("expected deterministic partial order, got result=%+v err=%v", result, err)
	}
}

func TestDecodeBoundsProvenanceAndCancellation(t *testing.T) {
	input, err := NormalizeText(context.Background(), "SGVsbG8=", DefaultInputLimits())
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	original := append([]byte(nil), input.Bytes...)
	limits := DefaultInputLimits()
	limits.MaxOutputBytes = 2
	result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 0 || len(result.Warnings) != 1 {
		t.Fatalf("expected output limit, got result=%+v err=%v", result, err)
	}
	if string(input.Bytes) != string(original) {
		t.Fatal("decoder mutated normalized source bytes")
	}

	bad := input
	bad.SourceSHA256 = "not-a-source-hash"
	if _, err := Decode(context.Background(), DecodeRequest{Input: bad, Hypotheses: []string{decodeBase64}}, DefaultInputLimits()); err == nil {
		t.Fatal("expected source identity rejection")
	}
	if _, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{"unknown"}}, DefaultInputLimits()); err == nil {
		t.Fatal("expected unsupported hypothesis rejection")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	result, err = Decode(cancelled, DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, DefaultInputLimits())
	if err == nil || !result.Partial || len(result.Candidates) != 0 {
		t.Fatalf("expected cancellation, got result=%+v err=%v", result, err)
	}
}

func TestDecodeBinaryAndURLLiteralPlus(t *testing.T) {
	input, err := NormalizeText(context.Background(), "01000001 01000010", DefaultInputLimits())
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBinaryASCII}}, DefaultInputLimits())
	if err != nil || len(result.Candidates) != 1 || string(result.Candidates[0].Output) != "AB" {
		t.Fatalf("binary decode: result=%+v err=%v", result, err)
	}

	input, err = NormalizeText(context.Background(), "%2B+%2F", DefaultInputLimits())
	if err != nil {
		t.Fatalf("normalize URL: %v", err)
	}
	result, err = Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeURL}}, DefaultInputLimits())
	if err != nil || len(result.Candidates) != 1 || string(result.Candidates[0].Output) != "++/" {
		t.Fatalf("URL decode: result=%+v err=%v", result, err)
	}
}

func TestDecodeEncodingVariantsAndInvalidOutput(t *testing.T) {
	cases := []struct {
		name       string
		encoded    string
		hypothesis string
		want       string
	}{
		{name: "base64 unpadded", encoded: "SGk", hypothesis: decodeBase64, want: "Hi"},
		{name: "base64url padded", encoded: "SGk=", hypothesis: decodeBase64URL, want: "Hi"},
		{name: "base32 six padding", encoded: "MY======", hypothesis: decodeBase32, want: "f"},
		{name: "base32 four padding", encoded: "MZXQ====", hypothesis: decodeBase32, want: "fo"},
		{name: "base32 three padding", encoded: "MZXW6===", hypothesis: decodeBase32, want: "foo"},
		{name: "base32 one padding", encoded: "MZXW6YQ=", hypothesis: decodeBase32, want: "foob"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			input, err := NormalizeText(context.Background(), test.encoded, DefaultInputLimits())
			if err != nil {
				t.Fatal(err)
			}
			result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{test.hypothesis}}, DefaultInputLimits())
			if err != nil || len(result.Candidates) != 1 || string(result.Candidates[0].Output) != test.want {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}

	input, err := NormalizeText(context.Background(), "ff", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeHex}}, DefaultInputLimits())
	if err != nil || len(result.Candidates) != 1 || result.Candidates[0].UTF8Valid || result.Candidates[0].OutputText != "" {
		t.Fatalf("invalid UTF-8 output result=%+v err=%v", result, err)
	}
}

func TestDecodeCandidateEvidenceAndEmptyBounds(t *testing.T) {
	input, err := NormalizeText(context.Background(), "AA", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultInputLimits()
	limits.MaxCandidates = 1
	result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64, decodeBase64URL}}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 1 || len(result.Warnings) != 1 {
		t.Fatalf("candidate bound result=%+v err=%v", result, err)
	}

	input, err = NormalizeText(context.Background(), "%", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	limits = DefaultInputLimits()
	limits.MaxEvidence = 1
	result, err = Decode(context.Background(), DecodeRequest{Input: input}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 0 || len(result.Warnings) != 1 {
		t.Fatalf("evidence bound result=%+v err=%v", result, err)
	}

	input, err = NormalizeText(context.Background(), "", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err = Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, DefaultInputLimits())
	if err == nil || !result.Partial || len(result.Candidates) != 0 {
		t.Fatalf("empty input result=%+v err=%v", result, err)
	}
}

func TestDecodeActiveCancellationAndCanonicalSourceIdentity(t *testing.T) {
	data := bytes.Repeat([]byte("A"), decodeChunkBytes*16)
	ctx := &cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}
	if _, err := decodeBase64Value(ctx, data, false, DefaultInputLimits().MaxOutputBytes); err != context.Canceled {
		t.Fatalf("expected active Base64 cancellation, got %v", err)
	}
	ctx = &cancelDuringScanContext{Context: context.Background(), cancelAfter: 0}
	if _, err := hashDecodeBytesContext(ctx, data); err != context.Canceled {
		t.Fatalf("expected active hash cancellation, got %v", err)
	}

	input, err := NormalizeText(context.Background(), "SGk=", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	input.SourceSHA256 = "A" + input.SourceSHA256[1:]
	if _, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, DefaultInputLimits()); err == nil {
		t.Fatal("uppercase source hash unexpectedly accepted")
	}
	input.SourceSHA256 = input.SourceSHA256 + "0"
	if _, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, DefaultInputLimits()); err == nil {
		t.Fatal("overlong source hash unexpectedly accepted")
	}
}
