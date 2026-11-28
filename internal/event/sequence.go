package event

import (
	"math"
	"sync"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

// Sequencer allocates authoritative monotonic sequence numbers per session.
// It has no package-global state and is safe for concurrent callers.
type Sequencer struct {
	mu   sync.Mutex
	next map[core.SessionID]uint64
}

// NewSequencer constructs an empty per-session sequencer.
func NewSequencer() *Sequencer {
	return &Sequencer{next: make(map[core.SessionID]uint64)}
}

// Next allocates the next sequence number, starting at one.
func (sequencer *Sequencer) Next(sessionID core.SessionID) (uint64, error) {
	if sequencer == nil {
		return 0, core.NewError(core.Internal, "event sequencing", "event sequencer is nil", nil, false)
	}
	if sessionID.IsZero() {
		return 0, invalid("event sequencing", "session ID is required")
	}
	sequencer.mu.Lock()
	defer sequencer.mu.Unlock()
	if sequencer.next == nil {
		sequencer.next = make(map[core.SessionID]uint64)
	}
	current := sequencer.next[sessionID]
	if current == math.MaxUint64 {
		return 0, core.NewError(core.Internal, "event sequencing", "session sequence exhausted", nil, false)
	}
	next := current + 1
	sequencer.next[sessionID] = next
	return next, nil
}
