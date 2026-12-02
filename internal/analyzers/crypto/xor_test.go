package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestRankSingleByteXORKnownKeyAndProvenance(t *testing.T) {
	plaintext := []byte("Hello world")
	key := byte(0x42)
	ciphertext := make([]byte, len(plaintext))
	for index, value := range plaintext {
		ciphertext[index] = value ^ key
	}
	input, err := normalizeBytes(context.Background(), ciphertext, SourceText, "", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	original := append([]byte(nil), input.Bytes...)
	result, err := RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: []byte{key}}, DefaultInputLimits())
	if err != nil || result.Partial || len(result.Candidates) != 1 {
		t.Fatalf("result=%+v err=%v", result, err)
	}
	candidate := result.Candidates[0]
	if candidate.Key != key || candidate.KeyHex != "42" || candidate.Hypothesis != "single-byte-xor-0x42" || candidate.Stage != 1 || string(candidate.Output) != string(plaintext) {
		t.Fatalf("candidate=%+v", candidate)
	}
	if candidate.Score < 0 || candidate.Score > 100 || candidate.VerificationStatus != core.VerificationHeuristic || candidate.OutputText != string(plaintext) || !candidate.UTF8Valid {
		t.Fatalf("score/text/status=%+v", candidate)
	}
	if !bytes.Equal(input.Bytes, original) || candidate.SourceSHA256 != input.SourceSHA256 || result.OutputBytes != int64(len(plaintext)) || result.TemporaryBytesUsed != 0 {
		t.Fatalf("provenance/accounting result=%+v", result)
	}
	digest := sha256.Sum256(plaintext)
	if candidate.OutputSHA256 != hex.EncodeToString(digest[:]) {
		t.Fatalf("output hash=%q", candidate.OutputSHA256)
	}
}

func TestRankSingleByteXORAllKeysRankingAndTieBreak(t *testing.T) {
	input, err := NormalizeText(context.Background(), "A", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := RankSingleByteXOR(context.Background(), XORRequest{Input: input}, DefaultInputLimits())
	if err == nil || !result.Partial || len(result.Candidates) != DefaultInputLimits().MaxCandidates || len(result.Warnings) != 1 {
		t.Fatalf("expected bounded all-key result=%+v err=%v", result, err)
	}
	for index := 1; index < len(result.Candidates); index++ {
		left, right := result.Candidates[index-1], result.Candidates[index]
		if left.Score < right.Score || left.Score == right.Score && left.Key > right.Key {
			t.Fatalf("candidates not stably ranked at %d: %#v then %#v", index, left, right)
		}
	}
	if result.OutputBytes != int64(len(result.Candidates)) || len(result.Candidates[0].Signals) == 0 {
		t.Fatalf("ranking accounting/signals=%+v", result)
	}

	tieInput, err := normalizeBytes(context.Background(), []byte{0xff}, SourceText, "", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	tieResult, err := RankSingleByteXOR(context.Background(), XORRequest{Input: tieInput, Keys: []byte{1, 0}}, DefaultInputLimits())
	if err != nil || len(tieResult.Candidates) != 2 || tieResult.Candidates[0].Key != 0 || tieResult.Candidates[1].Key != 1 {
		t.Fatalf("tie ordering result=%+v err=%v", tieResult, err)
	}
}

func TestRankSingleByteXORKeyValidationAndLimits(t *testing.T) {
	input, err := NormalizeText(context.Background(), "hello", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := RankXOR(context.Background(), XORRequest{Input: input, Keys: []byte{2, 2, 3}}, DefaultInputLimits())
	if err != nil || result.Partial || len(result.Candidates) != 2 || result.Candidates[0].Key != 2 || result.Candidates[1].Key != 3 {
		t.Fatalf("dedup result=%+v err=%v", result, err)
	}
	for _, keys := range [][]byte{{}, bytes.Repeat([]byte{1}, maxXORKeys+1)} {
		if _, err := RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: keys}, DefaultInputLimits()); err == nil {
			t.Fatalf("invalid key list %v unexpectedly accepted", keys[:minInt(len(keys), 4)])
		}
	}
	limits := DefaultInputLimits()
	limits.MaxOutputBytes = 2
	result, err = RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: []byte{1}}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 0 || len(result.Warnings) != 1 {
		t.Fatalf("output limit result=%+v err=%v", result, err)
	}
	limits = DefaultInputLimits()
	limits.MaxCandidates = 1
	result, err = RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: []byte{1, 2}}, limits)
	if err == nil || !result.Partial || len(result.Candidates) != 1 || len(result.Warnings) != 1 {
		t.Fatalf("candidate limit result=%+v err=%v", result, err)
	}
	limits = DefaultInputLimits()
	limits.MaxEvidence = 1
	result, err = RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: []byte{1}}, limits)
	if err != nil || len(result.Candidates) != 1 || len(result.Candidates[0].Signals) > 1 {
		t.Fatalf("evidence limit result=%+v err=%v", result, err)
	}
	empty, err := NormalizeText(context.Background(), "", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := RankSingleByteXOR(context.Background(), XORRequest{Input: empty, Keys: []byte{0}}, DefaultInputLimits()); err == nil {
		t.Fatal("empty XOR input unexpectedly accepted")
	}
}

func TestRankSingleByteXORBinaryAndCancellation(t *testing.T) {
	input, err := normalizeBytes(context.Background(), []byte{0xff}, SourceText, "", DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	result, err := RankSingleByteXOR(context.Background(), XORRequest{Input: input, Keys: []byte{0}}, DefaultInputLimits())
	if err != nil || len(result.Candidates) != 1 || result.Candidates[0].UTF8Valid || result.Candidates[0].OutputText != "" || result.Candidates[0].Score < 0 {
		t.Fatalf("binary result=%+v err=%v", result, err)
	}
	data := bytes.Repeat([]byte("A"), decodeChunkBytes*16)
	ctx := &cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}
	if _, err := xorBytesContext(ctx, data, 0x42); err != context.Canceled {
		t.Fatalf("expected XOR cancellation, got %v", err)
	}
	ctx = &cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}
	if _, _, err := scoreXOROutput(ctx, data, DefaultInputLimits().MaxEvidence); err != context.Canceled {
		t.Fatalf("expected scoring cancellation, got %v", err)
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	result, err = RankSingleByteXOR(cancelled, XORRequest{Input: input, Keys: []byte{0}}, DefaultInputLimits())
	if err == nil || !result.Partial || len(result.Candidates) != 0 {
		t.Fatalf("pre-cancel result=%+v err=%v", result, err)
	}
}

func minInt(left, right int) int {
	if left < right {
		return left
	}
	return right
}
