package crypto

import (
	"bytes"
	"context"
	"reflect"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestCryptoKnownAnswerCorpus(t *testing.T) {
	decoderCases := []struct {
		name       string
		encoded    string
		hypothesis string
		want       string
	}{
		{name: "base64", encoded: "SGVsbG8=", hypothesis: decodeBase64, want: "Hello"},
		{name: "base64url", encoded: "SGVsbG8tXw", hypothesis: decodeBase64URL, want: "Hello-_"},
		{name: "base32", encoded: "JBSWY3DP", hypothesis: decodeBase32, want: "Hello"},
		{name: "hex", encoded: "48656c6c6f", hypothesis: decodeHex, want: "Hello"},
		{name: "binary-ascii", encoded: "01001000 01101001", hypothesis: decodeBinaryASCII, want: "Hi"},
		{name: "url", encoded: "Hello%20world%21", hypothesis: decodeURL, want: "Hello world!"},
	}
	for _, test := range decoderCases {
		t.Run("decode-"+test.name, func(t *testing.T) {
			input, err := NormalizeText(context.Background(), test.encoded, DefaultInputLimits())
			if err != nil {
				t.Fatal(err)
			}
			result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{test.hypothesis}}, DefaultInputLimits())
			if err != nil || result.Partial || len(result.Candidates) != 1 || string(result.Candidates[0].Output) != test.want || result.Candidates[0].Stage != 1 || result.Candidates[0].VerificationStatus != core.VerificationObserved {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}

	classicalCases := []struct {
		name       string
		input      string
		hypothesis string
		want       string
	}{
		{name: "rot13", input: "Hello, World!", hypothesis: classicalROT13, want: "Uryyb, Jbeyq!"},
		{name: "caesar-one", input: "AbZz!", hypothesis: "caesar-1", want: "BcAa!"},
		{name: "caesar-twenty-five", input: "AbZz!", hypothesis: "caesar-25", want: "ZaYy!"},
		{name: "atbash", input: "AbZz!", hypothesis: classicalAtbash, want: "ZyAa!"},
		{name: "morse", input: "... --- ... / .-", hypothesis: classicalMorse, want: "SOS A"},
		{name: "reversal", input: "héllo", hypothesis: classicalReversal, want: "olléh"},
	}
	for _, test := range classicalCases {
		t.Run("classical-"+test.name, func(t *testing.T) {
			input, err := NormalizeText(context.Background(), test.input, DefaultInputLimits())
			if err != nil {
				t.Fatal(err)
			}
			result, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{test.hypothesis}}, DefaultInputLimits())
			if err != nil || result.Partial || len(result.Candidates) != 1 || string(result.Candidates[0].Output) != test.want || result.Candidates[0].Stage != 1 {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}

	plaintext := []byte("Attack at dawn")
	key := byte(0x23)
	ciphertext := make([]byte, len(plaintext))
	for index, value := range plaintext {
		ciphertext[index] = value ^ key
	}
	input, err := normalizeBytes(context.Background(), ciphertext, SourceText, "", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: []byte{key}}, DefaultInputLimits())
	if err != nil || result.Partial || len(result.Candidates) != 1 || result.Candidates[0].Key != key || !bytes.Equal(result.Candidates[0].Output, plaintext) || result.Candidates[0].VerificationStatus != core.VerificationHeuristic {
		t.Fatalf("XOR result=%+v err=%v", result, err)
	}
}

func TestCryptoAmbiguousAndMalformedCorpus(t *testing.T) {
	ambiguous, err := NormalizeText(context.Background(), "abcdef012345", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	score := ScorePlausibility(ambiguous, "hex", DefaultInputLimits().MaxEvidence)
	if score.Score > 49 || !score.Capped || score.Confidence != core.ConfidenceLow || score.VerificationStatus != core.VerificationHeuristic {
		t.Fatalf("ambiguous score=%+v", score)
	}

	malformed := []struct {
		name       string
		encoded    string
		hypothesis string
	}{
		{name: "base64-padding", encoded: "SG=VsbG8=", hypothesis: decodeBase64},
		{name: "base64-trailing-bits", encoded: "Zh==", hypothesis: decodeBase64},
		{name: "base32-padding", encoded: "JBSWY3D=", hypothesis: decodeBase32},
		{name: "hex-whitespace", encoded: "48 65", hypothesis: decodeHex},
		{name: "binary-short-group", encoded: "0101", hypothesis: decodeBinaryASCII},
		{name: "url-escape", encoded: "hello%2", hypothesis: decodeURL},
	}
	for _, test := range malformed {
		t.Run("malformed-"+test.name, func(t *testing.T) {
			input, err := NormalizeText(context.Background(), test.encoded, DefaultInputLimits())
			if err != nil {
				t.Fatal(err)
			}
			result, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{test.hypothesis}}, DefaultInputLimits())
			if err == nil || !result.Partial || len(result.Candidates) != 0 || len(result.Warnings) != 1 {
				t.Fatalf("result=%+v err=%v", result, err)
			}
		})
	}

	input, err := NormalizeText(context.Background(), "hello", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{"caesar-0"}}, DefaultInputLimits()); err == nil {
		t.Fatal("unsupported classical hypothesis unexpectedly accepted")
	}
	if _, err := RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: []byte{}}, DefaultInputLimits()); err == nil {
		t.Fatal("empty XOR key list unexpectedly accepted")
	}
	badSource := input
	badSource.SourceSHA256 = "not-a-source-hash"
	if _, err := Decode(context.Background(), DecodeRequest{Input: badSource, Hypotheses: []string{decodeBase64}}, DefaultInputLimits()); err == nil {
		t.Fatal("tampered source identity unexpectedly accepted")
	}
}

func TestCryptoLimitsDeterminismAndNoChainCorpus(t *testing.T) {
	input, err := NormalizeText(context.Background(), "SGVsbG8=", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	limits := DefaultInputLimits()
	limits.MaxOutputBytes = 2
	decoded, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, limits)
	if err == nil || !decoded.Partial || len(decoded.Candidates) != 0 || len(decoded.Warnings) != 1 {
		t.Fatalf("decoder output limit=%+v err=%v", decoded, err)
	}
	limits = DefaultInputLimits()
	limits.MaxCandidates = 1
	xor, err := RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: []byte{0, 1}}, limits)
	if err == nil || !xor.Partial || len(xor.Candidates) != 1 || len(xor.Warnings) != 1 {
		t.Fatalf("XOR candidate limit=%+v err=%v", xor, err)
	}
	limits = DefaultInputLimits()
	limits.MaxEvidence = 1
	reportInput, err := NormalizeText(context.Background(), "source", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	decodedCandidate := testDecodedCandidate(reportInput, "base64", []byte("flag{one}"))
	report, err := BuildReport(context.Background(), ReportRequest{Input: reportInput, Decoded: &DecodeResult{Candidates: []DecodedCandidate{decodedCandidate}}, Patterns: []string{`flag\{[^}]+\}`}}, limits)
	if err != nil || len(report.Candidates) != 1 || len(report.Candidates[0].Signals) > 1 || len(report.Candidates[0].FlagMatches) != 1 {
		t.Fatalf("report evidence limit=%+v err=%v", report, err)
	}

	first, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, DefaultInputLimits())
	if err != nil || !reflect.DeepEqual(first, second) {
		t.Fatalf("decode nondeterministic: first=%+v second=%+v err=%v", first, second, err)
	}
	classical, err := TransformClassical(context.Background(), TransformRequest{Input: input, Hypotheses: []string{classicalReversal}}, DefaultInputLimits())
	if err != nil || len(classical.Candidates) != 1 || classical.Candidates[0].Stage != 1 {
		t.Fatalf("no-chain classical result=%+v err=%v", classical, err)
	}
	report, err = BuildReport(context.Background(), ReportRequest{Input: input, Decoded: &first, Classical: &classical}, DefaultInputLimits())
	if err != nil || len(report.Candidates) != 2 || report.Candidates[0].Stage != 1 || report.Candidates[1].Stage != 1 {
		t.Fatalf("no-chain report=%+v err=%v", report, err)
	}
	for _, candidate := range report.Candidates {
		for _, provenance := range candidate.Provenance {
			if provenance.Stage != 1 {
				t.Fatalf("recursive provenance=%+v", candidate.Provenance)
			}
		}
	}
}

func TestCryptoCancellationCorpus(t *testing.T) {
	input, err := NormalizeText(context.Background(), "SGVsbG8=", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Decode(cancelled, DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, DefaultInputLimits()); err == nil {
		t.Fatal("cancelled decode unexpectedly succeeded")
	}
	if _, err := TransformClassical(cancelled, TransformRequest{Input: input, Hypotheses: []string{classicalROT13}}, DefaultInputLimits()); err == nil {
		t.Fatal("cancelled classical transformation unexpectedly succeeded")
	}
	if _, err := RankSingleByteXOR(cancelled, XORRequest{Input: input, Keys: []byte{0}}, DefaultInputLimits()); err == nil {
		t.Fatal("cancelled XOR unexpectedly succeeded")
	}
	decoded, err := Decode(context.Background(), DecodeRequest{Input: input, Hypotheses: []string{decodeBase64}}, DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	if result, err := BuildReport(cancelled, ReportRequest{Input: input, Decoded: &decoded}, DefaultInputLimits()); err == nil || !result.Partial {
		t.Fatalf("cancelled report result=%+v err=%v", result, err)
	}
}
