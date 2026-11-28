package analyzer

import (
	"fmt"
	"sort"
	"sync"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

// Entry is a registration snapshot. Capabilities are copied when returned;
// Analyzer is the explicitly registered implementation and must remain stable
// after registration.
type Entry struct {
	ID           core.AnalyzerID
	Version      string
	Capabilities Capabilities
	Analyzer     Analyzer
}

// Registry owns an explicit set of analyzers. Registration is expected during
// startup; lookups and snapshots are safe for concurrent callers.
type Registry struct {
	mu            sync.RWMutex
	registrations map[core.AnalyzerID]Entry
}

// NewRegistry constructs an empty registry with no package-global state.
func NewRegistry() *Registry {
	return &Registry{registrations: make(map[core.AnalyzerID]Entry)}
}

// Register validates and records one analyzer. Existing IDs are never
// overwritten.
func (registry *Registry) Register(candidate Analyzer) error {
	if registry == nil {
		return core.NewError(core.Internal, "analyzer registration", "analyzer registry is nil", nil, false)
	}
	if candidate == nil {
		return core.NewError(core.InvalidInput, "analyzer registration", "analyzer is nil", nil, false)
	}
	id := candidate.ID()
	if id.IsZero() {
		return core.NewError(core.InvalidInput, "analyzer registration", "analyzer ID is required", nil, false)
	}
	version := candidate.Version()
	if err := validateVersion(version); err != nil {
		return core.NewError(core.InvalidInput, "analyzer registration", "analyzer version: "+err.Error(), nil, false)
	}
	capabilities := candidate.Capabilities().Clone()
	if err := ValidateCapabilities(capabilities); err != nil {
		return err
	}
	entry := Entry{ID: id, Version: version, Capabilities: capabilities, Analyzer: candidate}

	registry.mu.Lock()
	defer registry.mu.Unlock()
	if registry.registrations == nil {
		registry.registrations = make(map[core.AnalyzerID]Entry)
	}
	if _, exists := registry.registrations[id]; exists {
		return core.NewError(core.InvalidInput, "analyzer registration", fmt.Sprintf("analyzer %q is already registered", id), nil, false)
	}
	registry.registrations[id] = entry
	return nil
}

// Lookup returns the registered analyzer for id. The not-found result is a
// typed missing-dependency error and never prints or terminates the process.
func (registry *Registry) Lookup(id core.AnalyzerID) (Analyzer, error) {
	if registry == nil {
		return nil, core.NewError(core.Internal, "analyzer lookup", "analyzer registry is nil", nil, false)
	}
	if id.IsZero() {
		return nil, core.NewError(core.InvalidInput, "analyzer lookup", "analyzer ID is required", nil, false)
	}
	registry.mu.RLock()
	entry, exists := registry.registrations[id]
	registry.mu.RUnlock()
	if !exists {
		return nil, core.NewError(core.MissingDependency, "analyzer lookup", "analyzer is not registered", nil, false)
	}
	return entry.Analyzer, nil
}

// List returns a deterministic ID-sorted snapshot. Capability slices are
// defensive copies, so changing the returned entries cannot alter the
// registry's declarations.
func (registry *Registry) List() []Entry {
	if registry == nil {
		return nil
	}
	registry.mu.RLock()
	entries := make([]Entry, 0, len(registry.registrations))
	for _, entry := range registry.registrations {
		entry.Capabilities = entry.Capabilities.Clone()
		entries = append(entries, entry)
	}
	registry.mu.RUnlock()
	sort.Slice(entries, func(left, right int) bool {
		return entries[left].ID < entries[right].ID
	})
	return entries
}
