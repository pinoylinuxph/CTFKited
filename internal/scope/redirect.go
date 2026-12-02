package scope

import (
	"fmt"
	"net/url"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const maxRedirectHops = 10

// ValidateRedirect resolves one Location value syntactically and applies the
// complete P07-U001 static scope check. It never resolves DNS or follows the
// redirect. A true result means the caller may perform the next DNS/dial
// boundary; hostname targets may still require ResolveAndValidate.
func ValidateRedirect(sc NormalizedScope, baseURL, location string, hops int, seen map[string]struct{}) (NormalizedURL, bool, error) {
	if hops < 0 || hops >= maxRedirectHops {
		return NormalizedURL{}, false, core.NewError(core.ScopeViolation, "scope.redirect", "redirect hop limit exceeded", nil, false)
	}
	base, matched, err := MatchURL(sc, baseURL)
	if err != nil {
		return NormalizedURL{}, false, err
	}
	if !matched {
		return NormalizedURL{}, false, core.NewError(core.ScopeViolation, "scope.redirect", "base URL is outside scope", nil, false)
	}
	if location == "" {
		return base, false, nil
	}
	baseParsed, err := url.Parse(baseURL)
	if err != nil || !baseParsed.IsAbs() || baseParsed.Host == "" {
		return NormalizedURL{}, false, invalid("scope.redirect.base", "base URL is not a valid absolute URL")
	}
	locationParsed, err := url.Parse(location)
	if err != nil {
		return NormalizedURL{}, false, invalid("scope.redirect.location", "redirect location is malformed")
	}
	resolved := baseParsed.ResolveReference(locationParsed)
	candidate, matched, err := MatchURL(sc, resolved.String())
	if err != nil {
		return NormalizedURL{}, false, err
	}
	if !matched {
		return candidate, false, core.NewError(core.ScopeViolation, "scope.redirect", "redirect target is outside scope", nil, false)
	}
	key := redirectKey(candidate)
	if seen != nil {
		if _, exists := seen[key]; exists {
			return candidate, false, core.NewError(core.ScopeViolation, "scope.redirect", "redirect loop detected", nil, false)
		}
		seen[key] = struct{}{}
	}
	return candidate, true, nil
}

func redirectKey(target NormalizedURL) string {
	return fmt.Sprintf("%s://%s:%d%s", target.Scheme, target.Hostname, target.Port, target.Path)
}

// RedirectKey exposes the canonical loop key for callers that need to seed a
// visited set with the initial URL before the first redirect.
func RedirectKey(target NormalizedURL) string {
	return redirectKey(target)
}

// MaxRedirectHops returns the fixed redirect bound without exposing mutable
// package state.
func MaxRedirectHops() int {
	return maxRedirectHops
}
