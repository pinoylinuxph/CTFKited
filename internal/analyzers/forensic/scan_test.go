package forensic

import (
	"bytes"
	"context"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestScanStateFindsStringsSignaturesAndCandidates(t *testing.T) {
	state, err := newScanState(ScanOptions{Patterns: []string{`(?i)flag\{[^}]+\}`}, MaxCandidates: 8})
	if err != nil {
		t.Fatalf("newScanState() error = %v", err)
	}
	input := append([]byte("prefix\x00"), []byte("flag{One}\x00")...)
	input = append(input, []byte{0x00, 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a}...)
	state.consume(input)
	stringsFound, magic, candidates := state.observations()
	if len(stringsFound) != 2 || stringsFound[1].Value != "flag{One}" {
		t.Fatalf("strings = %#v, want bounded printable observations", stringsFound)
	}
	if len(magic) != 1 || magic[0].Name != "png" || magic[0].Offset != int64(len("prefix\x00flag{One}\x00"))+1 {
		t.Fatalf("magic = %#v, want PNG at embedded offset", magic)
	}
	if len(candidates) != 1 || candidates[0].VerificationStatus != core.VerificationUnverified {
		t.Fatalf("candidates = %#v, want one unverified candidate", candidates)
	}
}

func TestScanStateHandlesReaderChunkBoundaries(t *testing.T) {
	state, err := newScanState(ScanOptions{})
	if err != nil {
		t.Fatalf("newScanState() error = %v", err)
	}
	state.consume([]byte("ab"))
	state.consume([]byte{'c', 'd', 0x00, 0x89, 'P'})
	state.consume([]byte{'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a})
	stringsFound, magic, _ := state.observations()
	if len(stringsFound) != 1 || stringsFound[0].Value != "abcd" || stringsFound[0].Offset != 0 {
		t.Fatalf("strings = %#v, want one boundary-spanning run", stringsFound)
	}
	if len(magic) != 1 || magic[0].Name != "png" || magic[0].Offset != 5 {
		t.Fatalf("magic = %#v, want boundary-spanning PNG at offset 5", magic)
	}
}

func TestStreamDigestWithScanRejectsCancellationAfterScannerChunk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	reader := &cancelAfterRead{data: []byte("flag{chunk}"), cancel: cancel}
	state, err := newScanState(ScanOptions{Patterns: []string{`flag\{[^}]+\}`}})
	if err != nil {
		t.Fatalf("newScanState() error = %v", err)
	}
	_, _, err = streamDigestWithScan(ctx, reader, 1024, state)
	if err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("streamDigestWithScan() error = %v, want cancellation", err)
	}
	stringsFound, _, candidates := state.observations()
	if len(stringsFound) != 1 || len(candidates) != 1 {
		t.Fatalf("scanner observations = %#v/%#v, want consumed chunk before cancellation", stringsFound, candidates)
	}
}

func TestScanStateDeduplicatesCandidatesAndBoundsStrings(t *testing.T) {
	state, err := newScanState(ScanOptions{Patterns: []string{`flag\{[^}]+\}`}, MaxCandidates: 8})
	if err != nil {
		t.Fatalf("newScanState() error = %v", err)
	}
	input := bytes.Repeat([]byte{'A'}, maxPrintableStringBytes+100)
	input = append(input, 0)
	input = append(input, []byte("flag{x}\x00flag{x}")...)
	state.consume(input)
	stringsFound, _, candidates := state.observations()
	if len(stringsFound) != 3 || !stringsFound[0].Truncated || stringsFound[1].Value != "flag{x}" || stringsFound[2].Value != "flag{x}" {
		t.Fatalf("strings = %#v, want one truncated run and two separate flag runs", stringsFound)
	}
	if len(candidates) != 1 || candidates[0].NormalizedValue != "flag{x}" {
		t.Fatalf("candidates = %#v, want within-input deduplication", candidates)
	}
}

func TestNewScanStateRejectsMalformedAndUnboundedOptions(t *testing.T) {
	tooManyPatterns := make([]string, maxFlagPatterns+1)
	for name, options := range map[string]ScanOptions{
		"invalid pattern":     {Patterns: []string{"["}},
		"negative candidates": {MaxCandidates: -1},
		"too many patterns":   {Patterns: tooManyPatterns},
		"too many candidates": {MaxCandidates: maxCandidateObservations + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := newScanState(options); err == nil || core.KindOf(err) != core.InvalidInput {
				t.Fatalf("newScanState() error = %v, want bounded invalid-input error", err)
			}
		})
	}
}

type cancelAfterRead struct {
	data   []byte
	cancel context.CancelFunc
	read   bool
}

func (reader *cancelAfterRead) Read(buffer []byte) (int, error) {
	if reader.read {
		return 0, context.Canceled
	}
	reader.read = true
	count := copy(buffer, reader.data)
	reader.cancel()
	return count, nil
}
