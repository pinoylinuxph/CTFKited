package scope

import (
	"context"
	"errors"
	"net"
	"reflect"
	"strconv"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

type fakeResolver struct {
	addresses []net.IP
	sequence  [][]net.IP
	err       error
	calls     []string
}

func (resolver *fakeResolver) LookupIP(ctx context.Context, host string) ([]net.IP, error) {
	resolver.calls = append(resolver.calls, host)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if resolver.err != nil {
		return nil, resolver.err
	}
	if len(resolver.sequence) > 0 {
		index := len(resolver.calls) - 1
		if index >= len(resolver.sequence) {
			index = len(resolver.sequence) - 1
		}
		return cloneIPs(resolver.sequence[index]), nil
	}
	return cloneIPs(resolver.addresses), nil
}

type fakeDialer struct {
	addresses []string
	err       error
}

func (dialer *fakeDialer) DialContext(_ context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" {
		return nil, errors.New("unexpected network")
	}
	dialer.addresses = append(dialer.addresses, address)
	if dialer.err != nil {
		return nil, dialer.err
	}
	client, server := net.Pipe()
	_ = server.Close()
	return client, nil
}

func dnsTestScope(t *testing.T) (NormalizedScope, NormalizedURL) {
	t.Helper()
	sc, err := NormalizeScope(ScopeSpec{
		Version:   1,
		Hostnames: []string{"challenge.test"},
		CIDRs:     []string{"203.0.113.0/24", "2001:db8::/32"},
		Ports:     []uint16{80},
		Schemes:   []string{"http"},
		Paths:     []string{"/"},
	})
	if err != nil {
		t.Fatalf("NormalizeScope() error = %v", err)
	}
	target, matched, err := MatchURL(sc, "http://challenge.test/")
	if err != nil || !matched || !target.DNSValidationRequired {
		t.Fatalf("MatchURL() target=%+v matched=%v err=%v", target, matched, err)
	}
	return sc, target
}

func TestResolveAndValidateCanonicalizesAllAddresses(t *testing.T) {
	sc, target := dnsTestScope(t)
	resolver := &fakeResolver{addresses: []net.IP{
		net.ParseIP("2001:db8::2"), net.ParseIP("203.0.113.8"), net.ParseIP("203.0.113.8"), net.ParseIP("2001:db8::1"),
	}}
	result, err := ResolveAndValidate(context.Background(), resolver, sc, target)
	if err != nil {
		t.Fatalf("ResolveAndValidate() error = %v", err)
	}
	want := []net.IP{net.ParseIP("203.0.113.8").To4(), net.ParseIP("2001:db8::1"), net.ParseIP("2001:db8::2")}
	if !reflect.DeepEqual(result.Addresses, want) {
		t.Fatalf("addresses = %#v, want %#v", result.Addresses, want)
	}
	if result.Hostname != "challenge.test" || result.Port != 80 || result.ScopeHash != sc.SHA256 || len(resolver.calls) != 1 {
		t.Fatalf("result = %+v calls=%v", result, resolver.calls)
	}
	result.Addresses[0][0] = 1
	if resolver.addresses[1].String() != "203.0.113.8" || result.ScopeHash == "" {
		t.Fatal("validated addresses retained mutable resolver state")
	}
}

func TestResolveAndValidateRejectsMixedOrUnsafeResults(t *testing.T) {
	sc, target := dnsTestScope(t)
	unsafe := []struct {
		name      string
		addresses []net.IP
		scope     NormalizedScope
		target    NormalizedURL
	}{
		{name: "out of cidr", addresses: []net.IP{net.ParseIP("203.0.114.8")}, scope: sc, target: target},
		{name: "mixed", addresses: []net.IP{net.ParseIP("203.0.113.8"), net.ParseIP("203.0.114.8")}, scope: sc, target: target},
	}
	for _, test := range unsafe {
		t.Run(test.name, func(t *testing.T) {
			resolver := &fakeResolver{addresses: test.addresses}
			if _, err := ResolveAndValidate(context.Background(), resolver, test.scope, test.target); err == nil || core.KindOf(err) != core.ScopeViolation {
				t.Fatalf("error = %v, want scope violation", err)
			}
		})
	}
	publicOnly, err := NormalizeScope(ScopeSpec{Version: 1, Hostnames: []string{"challenge.test"}, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}})
	if err != nil {
		t.Fatal(err)
	}
	privateTarget, matched, err := MatchURL(publicOnly, "http://challenge.test/")
	if err != nil || !matched {
		t.Fatalf("private policy target = %+v matched=%v err=%v", privateTarget, matched, err)
	}
	if _, err := ResolveAndValidate(context.Background(), &fakeResolver{addresses: []net.IP{net.ParseIP("127.0.0.1")}}, publicOnly, privateTarget); err == nil || core.KindOf(err) != core.ScopeViolation {
		t.Fatalf("private result error = %v, want scope violation", err)
	}
}

func TestResolveAndValidateAllowsExplicitLocalCIDR(t *testing.T) {
	sc, err := NormalizeScope(ScopeSpec{Version: 1, Hostnames: []string{"local.test"}, CIDRs: []string{"127.0.0.1/32"}, Ports: []uint16{8080}, Schemes: []string{"http"}, Paths: []string{"/"}, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	target, matched, err := MatchURL(sc, "http://local.test:8080/")
	if err != nil || !matched {
		t.Fatalf("target=%+v matched=%v err=%v", target, matched, err)
	}
	if _, err := ResolveAndValidate(context.Background(), &fakeResolver{addresses: []net.IP{net.ParseIP("127.0.0.1")}}, sc, target); err != nil {
		t.Fatalf("explicit local result error = %v", err)
	}
}

func TestResolveAndValidateCancellationAndAddressLimit(t *testing.T) {
	_, target := dnsTestScope(t)
	sc, _ := NormalizeScope(ScopeSpec{Version: 1, Hostnames: []string{"challenge.test"}, CIDRs: []string{"203.0.113.0/24"}, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	resolver := &fakeResolver{addresses: []net.IP{net.ParseIP("203.0.113.1")}}
	if _, err := ResolveAndValidate(ctx, resolver, sc, target); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancel error = %v, want cancelled", err)
	}
	addresses := make([]net.IP, 0, maxResolvedAddresses+1)
	for index := 1; index <= maxResolvedAddresses+1; index++ {
		addresses = append(addresses, net.ParseIP("203.0.113."+strconv.Itoa(index)))
	}
	if _, err := ResolveAndValidate(context.Background(), &fakeResolver{addresses: addresses}, sc, target); err == nil || core.KindOf(err) != core.ScopeViolation {
		t.Fatalf("limit error = %v, want scope violation", err)
	}
}

func TestResolveAndDialUsesFreshNumericValidation(t *testing.T) {
	sc, target := dnsTestScope(t)
	resolver := &fakeResolver{sequence: [][]net.IP{{net.ParseIP("203.0.113.7")}, {net.ParseIP("203.0.113.8")}}}
	dialer := &fakeDialer{}
	conn, address, err := ResolveAndDial(context.Background(), resolver, dialer, sc, target)
	if err != nil {
		t.Fatalf("first ResolveAndDial() error = %v", err)
	}
	_ = conn.Close()
	if address.String() != "203.0.113.7" || !reflect.DeepEqual(dialer.addresses, []string{"203.0.113.7:80"}) {
		t.Fatalf("first address=%v dial=%v", address, dialer.addresses)
	}
	conn, address, err = ResolveAndDial(context.Background(), resolver, dialer, sc, target)
	if err != nil {
		t.Fatalf("second ResolveAndDial() error = %v", err)
	}
	_ = conn.Close()
	if address.String() != "203.0.113.8" || !reflect.DeepEqual(dialer.addresses, []string{"203.0.113.7:80", "203.0.113.8:80"}) || len(resolver.calls) != 2 {
		t.Fatalf("second address=%v dial=%v resolver_calls=%v", address, dialer.addresses, resolver.calls)
	}
}

func TestResolveAndDialNeverDialsUnsafeResult(t *testing.T) {
	sc, target := dnsTestScope(t)
	dialer := &fakeDialer{}
	if _, _, err := ResolveAndDial(context.Background(), &fakeResolver{addresses: []net.IP{net.ParseIP("203.0.114.7")}}, dialer, sc, target); err == nil || len(dialer.addresses) != 0 {
		t.Fatalf("unsafe dial result = %v calls=%v", err, dialer.addresses)
	}
}

func TestDialValidatedMapsCancellationAndDialFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	target := ValidatedAddresses{Hostname: "challenge.test", Port: 80, Addresses: []net.IP{net.ParseIP("203.0.113.7")}}
	if _, _, err := DialValidated(ctx, &fakeDialer{}, target); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancel dial error = %v", err)
	}
	if _, _, err := DialValidated(context.Background(), &fakeDialer{err: errors.New("failed")}, target); err == nil || core.KindOf(err) != core.ToolExecution {
		t.Fatalf("failed dial error = %v", err)
	}
}

func cloneIPs(values []net.IP) []net.IP {
	result := make([]net.IP, 0, len(values))
	for _, value := range values {
		result = append(result, append(net.IP(nil), value...))
	}
	return result
}
