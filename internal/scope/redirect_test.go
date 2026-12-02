package scope

import (
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func redirectTestScope(t *testing.T) NormalizedScope {
	t.Helper()
	sc, err := NormalizeScope(ScopeSpec{
		Version:   1,
		Hostnames: []string{"example.com", "example.net"},
		CIDRs:     []string{"203.0.113.0/24"},
		Ports:     []uint16{80},
		Schemes:   []string{"http"},
		Paths:     []string{"/api"},
	})
	if err != nil {
		t.Fatalf("NormalizeScope() error = %v", err)
	}
	return sc
}

func TestValidateRedirectResolvesRelativeAndCrossHostLocations(t *testing.T) {
	sc := redirectTestScope(t)
	base, matched, err := MatchURL(sc, "http://example.com/api/start")
	if err != nil || !matched {
		t.Fatalf("base=%+v matched=%v err=%v", base, matched, err)
	}
	seen := map[string]struct{}{RedirectKey(base): {}}
	candidate, follow, err := ValidateRedirect(sc, "http://example.com/api/start", "../api/v2?next=1", 0, seen)
	if err != nil || !follow || candidate.Hostname != "example.com" || candidate.Path != "/api/v2" || !candidate.DNSValidationRequired {
		t.Fatalf("relative candidate=%+v follow=%v err=%v", candidate, follow, err)
	}
	candidate, follow, err = ValidateRedirect(sc, "http://example.com/api/v2", "http://example.net/api/next", 1, seen)
	if err != nil || !follow || candidate.Hostname != "example.net" || !candidate.DNSValidationRequired {
		t.Fatalf("cross-host candidate=%+v follow=%v err=%v", candidate, follow, err)
	}
}

func TestValidateRedirectRejectsScopeEscapesAndUnsafeLocations(t *testing.T) {
	sc := redirectTestScope(t)
	if _, _, err := ValidateRedirect(sc, "http://evil.example/api/start", "/api/next", 0, nil); err == nil || core.KindOf(err) != core.ScopeViolation {
		t.Fatalf("out-of-scope base unexpectedly allowed: %v", err)
	}
	for _, location := range []string{
		"http://evil.example/api",
		"http://example.com/apix",
		"https://example.com/api",
		"http://example.com:81/api",
		"http://user:pass@example.com/api",
		"http://example.com/api#fragment",
	} {
		if _, _, err := ValidateRedirect(sc, "http://example.com/api/start", location, 0, nil); err == nil {
			t.Errorf("location %q unexpectedly succeeded", location)
		}
	}
}

func TestValidateRedirectRejectsLoopsAndHopLimits(t *testing.T) {
	sc := redirectTestScope(t)
	base, matched, err := MatchURL(sc, "http://example.com/api/start")
	if err != nil || !matched {
		t.Fatal(err)
	}
	seen := map[string]struct{}{RedirectKey(base): {}}
	if _, _, err := ValidateRedirect(sc, "http://example.com/api/start", "/api/start", 0, seen); err == nil || core.KindOf(err) != core.ScopeViolation {
		t.Fatalf("loop error = %v, want scope violation", err)
	}
	if _, _, err := ValidateRedirect(sc, "http://example.com/api/start", "/api/next", MaxRedirectHops(), nil); err == nil || core.KindOf(err) != core.ScopeViolation {
		t.Fatalf("hop-limit error = %v, want scope violation", err)
	}
}

func TestValidateRedirectEmptyLocationAndNoNetwork(t *testing.T) {
	sc := redirectTestScope(t)
	base, follow, err := ValidateRedirect(sc, "http://example.com/api/start", "", 0, nil)
	if err != nil || follow || base.Hostname != "example.com" || base.Path != "/api/start" {
		t.Fatalf("empty location base=%+v follow=%v err=%v", base, follow, err)
	}
}
