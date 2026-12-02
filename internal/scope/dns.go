package scope

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"strconv"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxResolvedAddresses = 32
)

// Resolver is the narrow DNS capability used by active web operations. A
// system resolver adapter may be supplied by a later transport unit; tests use
// deterministic fakes.
type Resolver interface {
	LookupIP(ctx context.Context, host string) ([]net.IP, error)
}

// Dialer is the narrow numeric-dial capability used by active web operations.
// Implementations receive only a validated numeric destination.
type Dialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
}

// ValidatedAddresses is the result of one connection-bound DNS validation.
// Addresses are canonical, sorted, deduplicated defensive copies. Callers
// must resolve again before a later connection attempt.
type ValidatedAddresses struct {
	Hostname  string
	Port      uint16
	Addresses []net.IP
	ScopeHash string
}

// ResolveAndValidate resolves a hostname target and validates every returned
// address against the normalized scope. It never dials or performs HTTP I/O.
func ResolveAndValidate(ctx context.Context, resolver Resolver, sc NormalizedScope, target NormalizedURL) (ValidatedAddresses, error) {
	if ctx == nil {
		return ValidatedAddresses{}, invalid("scope.resolve", "context must not be nil")
	}
	if resolver == nil {
		return ValidatedAddresses{}, invalid("scope.resolve", "resolver must not be nil")
	}
	if target.Hostname == "" || target.IP != nil || !target.HostnameMatched {
		return ValidatedAddresses{}, invalid("scope.resolve", "target is not an eligible hostname")
	}
	if !target.DNSValidationRequired && len(sc.CIDRs) > 0 {
		return ValidatedAddresses{}, invalid("scope.resolve", "hostname target is missing DNS validation handoff")
	}
	if target.Port == 0 {
		return ValidatedAddresses{}, invalid("scope.resolve", "target port must be between 1 and 65535")
	}
	if err := ctx.Err(); err != nil {
		return ValidatedAddresses{}, contextFailure("scope.resolve", err)
	}
	addresses, err := resolver.LookupIP(ctx, target.Hostname)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ValidatedAddresses{}, contextFailure("scope.resolve", ctxErr)
		}
		return ValidatedAddresses{}, coreToolError("scope.resolve", "DNS resolution failed", err)
	}
	if err := ctx.Err(); err != nil {
		return ValidatedAddresses{}, contextFailure("scope.resolve", err)
	}
	if len(addresses) == 0 {
		return ValidatedAddresses{}, scopeFailure("scope.resolve", "DNS returned no addresses")
	}
	if len(addresses) > maxResolvedAddresses {
		return ValidatedAddresses{}, scopeFailure("scope.resolve", "DNS result exceeds the address limit")
	}

	canonical := make([]net.IP, 0, len(addresses))
	for index, address := range addresses {
		ip, err := canonicalResolvedIP(address)
		if err != nil {
			return ValidatedAddresses{}, scopeFailure("scope.resolve", fmt.Sprintf("DNS address %d is invalid", index))
		}
		canonical = append(canonical, ip)
	}
	sort.Slice(canonical, func(i, j int) bool { return compareIP(canonical[i], canonical[j]) < 0 })
	canonical = dedupeIPs(canonical)
	for _, address := range canonical {
		if len(sc.CIDRs) > 0 && !matchCIDRs(sc.CIDRs, address) {
			return ValidatedAddresses{}, scopeFailure("scope.resolve", "a DNS address is outside the approved CIDRs")
		}
		if isDisallowedIP(address) && (!sc.AllowPrivate || len(sc.CIDRs) == 0) {
			return ValidatedAddresses{}, scopeFailure("scope.resolve", "a DNS address is private or local without explicit scope approval")
		}
	}

	result := ValidatedAddresses{
		Hostname:  target.Hostname,
		Port:      target.Port,
		ScopeHash: sc.SHA256,
		Addresses: make([]net.IP, 0, len(canonical)),
	}
	for _, address := range canonical {
		result.Addresses = append(result.Addresses, append(net.IP(nil), address...))
	}
	return result, nil
}

// ResolveAndDial performs a fresh DNS validation immediately before one
// numeric dial. Callers retry by calling this function again, which forces a
// new resolver result instead of reusing stale addresses.
func ResolveAndDial(ctx context.Context, resolver Resolver, dialer Dialer, sc NormalizedScope, target NormalizedURL) (net.Conn, net.IP, error) {
	validated, err := ResolveAndValidate(ctx, resolver, sc, target)
	if err != nil {
		return nil, nil, err
	}
	return DialValidated(ctx, dialer, validated)
}

// DialValidated dials the first deterministic address from a connection-bound
// validation result. It never resolves names and never accepts a hostname
// destination.
func DialValidated(ctx context.Context, dialer Dialer, target ValidatedAddresses) (net.Conn, net.IP, error) {
	if ctx == nil {
		return nil, nil, invalid("scope.dial", "context must not be nil")
	}
	if dialer == nil {
		return nil, nil, invalid("scope.dial", "dialer must not be nil")
	}
	if target.Hostname == "" || target.Port == 0 || len(target.Addresses) == 0 {
		return nil, nil, invalid("scope.dial", "validated target is incomplete")
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, contextFailure("scope.dial", err)
	}
	address := append(net.IP(nil), target.Addresses[0]...)
	if _, err := canonicalResolvedIP(address); err != nil {
		return nil, nil, scopeFailure("scope.dial", "validated target contains an invalid address")
	}
	destination := net.JoinHostPort(address.String(), strconv.Itoa(int(target.Port)))
	connection, err := dialer.DialContext(ctx, "tcp", destination)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, nil, contextFailure("scope.dial", ctxErr)
		}
		return nil, nil, coreToolError("scope.dial", "scoped numeric dial failed", err)
	}
	return connection, address, nil
}

func canonicalResolvedIP(address net.IP) (net.IP, error) {
	if address == nil {
		return nil, errors.New("nil address")
	}
	if ip4 := address.To4(); ip4 != nil {
		return append(net.IP(nil), ip4...), nil
	}
	if ip16 := address.To16(); ip16 != nil {
		return append(net.IP(nil), ip16...), nil
	}
	return nil, errors.New("invalid address")
}

func compareIP(left, right net.IP) int {
	left4, right4 := left.To4(), right.To4()
	if left4 != nil && right4 == nil {
		return -1
	}
	if left4 == nil && right4 != nil {
		return 1
	}
	return bytes.Compare(canonicalIP(left), canonicalIP(right))
}

func dedupeIPs(values []net.IP) []net.IP {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if !value.Equal(result[len(result)-1]) {
			result = append(result, value)
		}
	}
	return result
}

func contextFailure(operation string, err error) error {
	if errors.Is(err, context.DeadlineExceeded) {
		return core.NewError(core.Timeout, operation, "operation timed out", err, true)
	}
	return core.NewError(core.Cancelled, operation, "operation cancelled", err, true)
}

func scopeFailure(operation, message string) error {
	return core.NewError(core.ScopeViolation, operation, message, nil, false)
}

func coreToolError(operation, message string, cause error) error {
	return core.NewError(core.ToolExecution, operation, message, cause, true)
}
