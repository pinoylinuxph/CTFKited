package crypto

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type cancelDuringScanContext struct {
	context.Context
	checks      int
	cancelAfter int
}

func (c *cancelDuringScanContext) Err() error {
	c.checks++
	if c.checks > c.cancelAfter {
		return context.Canceled
	}
	return nil
}

func TestNormalizeTextPreservesProvenanceAndRejectsConflicts(t *testing.T) {
	text := "SGVsbG8="
	input, err := NormalizeText(context.Background(), text, DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(text))
	if input.Kind != SourceText || input.SourceSHA256 != hex.EncodeToString(want[:]) || input.SizeBytes != int64(len(text)) || input.Text != text || !input.UTF8Valid {
		t.Fatalf("normalized input = %#v", input)
	}
	if _, err := NormalizeInput(context.Background(), InputRequest{Text: &text, FilePath: "other"}, DefaultInputLimits()); err == nil {
		t.Fatal("conflicting sources unexpectedly accepted")
	}
	if _, err := NormalizeText(context.Background(), "has\x00nul", DefaultInputLimits()); err == nil {
		t.Fatal("NUL input unexpectedly accepted")
	}
	limits := DefaultInputLimits()
	limits.MaxInputBytes = 2
	if _, err := NormalizeText(context.Background(), "hello", limits); err == nil {
		t.Fatal("over-limit text unexpectedly accepted")
	}
}

func TestNormalizeFileBoundsAndBinaryObservation(t *testing.T) {
	dir := t.TempDir()
	filename := filepath.Join(dir, "sample.bin")
	data := []byte{0xff, 0x01, 0x02, 0x7f}
	if err := os.WriteFile(filename, data, 0600); err != nil {
		t.Fatal(err)
	}
	input, err := NormalizeFile(context.Background(), filename, DefaultInputLimits())
	if err != nil || input.Kind != SourceFile || input.UTF8Valid || input.SizeBytes != int64(len(data)) || string(input.Bytes) != string(data) {
		t.Fatalf("file input = %#v, err = %v", input, err)
	}
	limits := DefaultInputLimits()
	limits.MaxInputBytes = 2
	if _, err := NormalizeFile(context.Background(), filename, limits); err == nil {
		t.Fatal("oversized file unexpectedly accepted")
	}
	if err := os.Symlink(filename, filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := NormalizeFile(context.Background(), filepath.Join(dir, "link"), DefaultInputLimits()); err == nil {
		t.Fatal("symlink unexpectedly accepted")
	}
}

func TestAnalyzeInputScoresAndBoundsAmbiguity(t *testing.T) {
	text := "SGVsbG8="
	result, err := AnalyzeInput(context.Background(), InputRequest{Text: &text}, DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Observations) == 0 || len(result.Scores) == 0 {
		t.Fatalf("analysis = %#v", result)
	}
	if result.Scores[0].Hypothesis != "base64" || result.Scores[0].Score == 0 {
		t.Fatalf("scores = %#v", result.Scores)
	}
	for _, score := range result.Scores {
		if score.Score < 0 || score.Score > 100 || score.Confidence == "invalid" {
			t.Fatalf("invalid score = %#v", score)
		}
	}
	ambiguous := "abcdef012345"
	score := ScorePlausibility(NormalizedInput{Bytes: []byte(ambiguous), UTF8Valid: true}, "hex", 8)
	if score.Score > 49 || !score.Capped {
		t.Fatalf("alphabet-only score = %#v", score)
	}
	malformed := ScorePlausibility(NormalizedInput{Bytes: []byte("AB=C"), UTF8Valid: true}, "base64", 8)
	for _, signal := range malformed.Signals {
		if signal.Name == "base64-shape" {
			t.Fatalf("malformed padding received a base64 shape signal: %#v", malformed)
		}
	}
	malformedBase32 := ScorePlausibility(NormalizedInput{Bytes: []byte("ABCDEF=="), UTF8Valid: true}, "base32", 8)
	for _, signal := range malformedBase32.Signals {
		if signal.Name == "base32-shape" {
			t.Fatalf("malformed Base32 padding received a shape signal: %#v", malformedBase32)
		}
	}
	result, err = AnalyzeInput(context.Background(), InputRequest{Text: &text}, DefaultInputLimits())
	if err != nil {
		t.Fatal(err)
	}
	methods := make(map[string]bool, len(result.Observations))
	for _, observation := range result.Observations {
		methods[observation.Method] = true
	}
	if !methods["crypto.length-modulus"] || !methods["crypto.delimiter-line-shape"] {
		t.Fatalf("missing syntax observations = %#v", result.Observations)
	}
}

func TestAnalyzeInputCancellationAndLimits(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	text := "hello"
	if _, err := AnalyzeInput(ctx, InputRequest{Text: &text}, DefaultInputLimits()); err == nil {
		t.Fatal("cancelled analysis unexpectedly succeeded")
	}
	limits := DefaultInputLimits()
	limits.MaxCandidates = 1
	result, err := AnalyzeInput(context.Background(), InputRequest{Text: &text}, limits)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Scores) != 1 {
		t.Fatalf("candidate bound = %#v", result.Scores)
	}
	if _, err := NormalizeInput(context.Background(), InputRequest{}, DefaultInputLimits()); err == nil {
		t.Fatal("empty input unexpectedly accepted")
	}
	deadline := DefaultInputLimits()
	deadline.Deadline = time.Nanosecond
	if _, err := AnalyzeInput(context.Background(), InputRequest{Text: &text}, deadline); err == nil {
		t.Fatal("expired analysis deadline unexpectedly succeeded")
	}
	output := DefaultInputLimits()
	output.MaxOutputBytes = 1
	result, err = AnalyzeInput(context.Background(), InputRequest{Text: &text}, output)
	if err == nil || !result.Partial || result.OutputBytes <= output.MaxOutputBytes || result.TemporaryBytesUsed != 0 {
		t.Fatalf("output/temp budget result = %#v, err = %v", result, err)
	}
	if len(result.Scores) != 0 || len(result.Observations) != 0 {
		t.Fatalf("output budget retained evidence at a one-byte limit = %#v", result)
	}
	boundary := DefaultInputLimits()
	boundary.MaxInputBytes = 512 * 1024
	boundary.MaxOutputBytes = 256 * 1024
	largeText := strings.Repeat("A", 256*1024)
	result, err = AnalyzeInput(context.Background(), InputRequest{Text: &largeText}, boundary)
	if err == nil || !result.Partial || len(result.Input.Text) >= len(largeText) {
		t.Fatalf("serialized output boundary was not enforced: text=%d/%d result=%#v err=%v", len(result.Input.Text), len(largeText), result, err)
	}
}

func TestLargeScanCancellationBoundaries(t *testing.T) {
	data := bytes.Repeat([]byte{'A'}, 64*1024)
	if _, err := byteRatiosContext(&cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}, data); err == nil {
		t.Fatal("byte-ratio scan ignored mid-scan cancellation")
	}
	if err := validateBytesContext(&cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}, data); err == nil {
		t.Fatal("NUL validation ignored mid-scan cancellation")
	}
	if _, err := utf8ValidContext(&cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}, data); err == nil {
		t.Fatal("UTF-8 validation ignored mid-scan cancellation")
	}
	if _, err := alphabetSummaryContext(&cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}, data); err == nil {
		t.Fatal("alphabet scan ignored mid-scan cancellation")
	}
	metrics := inputMetrics{printable: 1}
	if _, err := scorePlausibilityWithMetricsContext(&cancelDuringScanContext{Context: context.Background(), cancelAfter: 1}, NormalizedInput{Bytes: data, UTF8Valid: true}, "base64", 8, metrics); err == nil {
		t.Fatal("hypothesis scan ignored mid-scan cancellation")
	}
}
