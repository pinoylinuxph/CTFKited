package analyzer

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func TestRegistryRejectsInvalidAndDuplicateAnalyzers(t *testing.T) {
	registry := NewRegistry()
	valid := fakeAnalyzer{id: "z-analyzer", version: "1.0.0", capabilities: validCapabilities(), analyze: func(_ context.Context, _ Request) (core.Result, error) { return core.Result{}, nil }}
	if err := registry.Register(valid); err != nil {
		t.Fatalf("Register(valid) error = %v", err)
	}
	if err := registry.Register(valid); core.KindOf(err) != core.InvalidInput {
		t.Fatalf("Register(duplicate) kind = %q, want %q", core.KindOf(err), core.InvalidInput)
	}
	invalid := fakeAnalyzer{id: "invalid", version: "1.0.0", capabilities: Capabilities{}, analyze: valid.analyze}
	if err := registry.Register(invalid); core.KindOf(err) != core.InvalidInput {
		t.Fatalf("Register(invalid) kind = %q, want %q", core.KindOf(err), core.InvalidInput)
	}
	zeroID := fakeAnalyzer{version: "1.0.0", capabilities: validCapabilities(), analyze: valid.analyze}
	if err := registry.Register(zeroID); core.KindOf(err) != core.InvalidInput {
		t.Fatalf("Register(zero ID) kind = %q, want %q", core.KindOf(err), core.InvalidInput)
	}
	invalidVersion := fakeAnalyzer{id: "invalid-version", version: "1.0", capabilities: validCapabilities(), analyze: valid.analyze}
	if err := registry.Register(invalidVersion); core.KindOf(err) != core.InvalidInput {
		t.Fatalf("Register(invalid version) kind = %q, want %q", core.KindOf(err), core.InvalidInput)
	}
}

func TestRegistryListsDeterministicallyAndCopiesCapabilities(t *testing.T) {
	registry := NewRegistry()
	for _, id := range []core.AnalyzerID{"z-analyzer", "a-analyzer", "m-analyzer"} {
		analyzer := fakeAnalyzer{id: id, version: "1.0.0", capabilities: validCapabilities(), analyze: func(_ context.Context, _ Request) (core.Result, error) { return core.Result{}, nil }}
		if err := registry.Register(analyzer); err != nil {
			t.Fatalf("Register(%q) error = %v", id, err)
		}
	}
	entries := registry.List()
	if len(entries) != 3 {
		t.Fatalf("List() length = %d, want 3", len(entries))
	}
	if got := fmt.Sprint(entries[0].ID, entries[1].ID, entries[2].ID); got != "a-analyzerm-analyzerz-analyzer" {
		t.Fatalf("List() order = %q, want sorted IDs", got)
	}
	entries[0].Capabilities.AcceptedInputTypes[0] = "changed"
	if got := registry.List()[0].Capabilities.AcceptedInputTypes[0]; got != "file/elf" {
		t.Fatalf("List() exposed mutable capabilities: %q", got)
	}
}

func TestRegistryLookupReturnsTypedNotFoundError(t *testing.T) {
	registry := NewRegistry()
	if _, err := registry.Lookup("missing"); core.KindOf(err) != core.MissingDependency {
		t.Fatalf("Lookup(missing) kind = %q, want %q", core.KindOf(err), core.MissingDependency)
	}
}

func TestRegistrySupportsConcurrentPostRegistrationReads(t *testing.T) {
	registry := NewRegistry()
	for index := 0; index < 8; index++ {
		id := core.AnalyzerID(fmt.Sprintf("analyzer-%02d", index))
		analyzer := fakeAnalyzer{id: id, version: "1.0.0", capabilities: validCapabilities(), analyze: func(_ context.Context, _ Request) (core.Result, error) { return core.Result{}, nil }}
		if err := registry.Register(analyzer); err != nil {
			t.Fatalf("Register(%q) error = %v", id, err)
		}
	}
	var group sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for iteration := 0; iteration < 100; iteration++ {
				if _, err := registry.Lookup("analyzer-03"); err != nil {
					t.Errorf("Lookup() error = %v", err)
					return
				}
				if got := len(registry.List()); got != 8 {
					t.Errorf("List() length = %d, want 8", got)
					return
				}
			}
		}()
	}
	group.Wait()
}
