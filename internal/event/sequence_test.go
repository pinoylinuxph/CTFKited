package event

import (
	"math"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestSequencerDetectsExhaustion(t *testing.T) {
	sequencer := NewSequencer()
	// This test uses package-private state only to exercise the overflow
	// boundary without allocating MaxUint64 events.
	sequencer.next[core.SessionID("session-overflow")] = math.MaxUint64
	if _, err := sequencer.Next("session-overflow"); err == nil {
		t.Fatal("Next() = nil error, want exhaustion error")
	}
}
