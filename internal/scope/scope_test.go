package scope

import (
	"errors"
	"net"
	"reflect"
	"testing"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

func testScope(t *testing.T) NormalizedScope {
	t.Helper()
	scope, err := NormalizeScope(ScopeSpec{
		Version:   1,
		Name:      "web",
		Hostnames: []string{"Example.COM.", "xn--bcher-kva.example"},
		CIDRs:     []string{"203.0.113.0/24"},
		Ports:     []uint16{443, 80, 443},
		Schemes:   []string{"HTTPS", "http"},
		Paths:     []string{"/api/"},
	})
	if err != nil {
		t.Fatalf("NormalizeScope() error = %v", err)
	}
	return scope
}

func TestNormalizeScopeCanonicalizesAndHashes(t *testing.T) {
	scope := testScope(t)
	if !reflect.DeepEqual(scope.Hostnames, []string{"example.com", "xn--bcher-kva.example"}) {
		t.Fatalf("hostnames = %#v", scope.Hostnames)
	}
	if !reflect.DeepEqual(scope.CIDRs, []string{"203.0.113.0/24"}) {
		t.Fatalf("cidrs = %#v", scope.CIDRs)
	}
	if !reflect.DeepEqual(scope.Ports, []uint16{80, 443}) || !reflect.DeepEqual(scope.Schemes, []string{"http", "https"}) {
		t.Fatalf("canonical scalar collections = %#v %#v", scope.Ports, scope.Schemes)
	}
	if !reflect.DeepEqual(scope.Paths, []string{"/api"}) || len(scope.SHA256) != 64 {
		t.Fatalf("paths/hash = %#v %q", scope.Paths, scope.SHA256)
	}
	other := testScope(t)
	if scope.SHA256 != other.SHA256 {
		t.Fatalf("same policy produced different hashes: %q != %q", scope.SHA256, other.SHA256)
	}
}

func TestNormalizeScopeCanonicalizesUnicodeHostname(t *testing.T) {
	scope, err := NormalizeScope(ScopeSpec{
		Version:   1,
		Hostnames: []string{"Bücher.Example"},
		Ports:     []uint16{443},
		Schemes:   []string{"https"},
		Paths:     []string{"/"},
	})
	if err != nil {
		t.Fatalf("NormalizeScope() error = %v", err)
	}
	if !reflect.DeepEqual(scope.Hostnames, []string{"xn--bcher-kva.example"}) {
		t.Fatalf("Unicode hostname = %#v", scope.Hostnames)
	}
	_, matched, err := MatchURL(scope, "https://bücher.example/")
	if err != nil || !matched {
		t.Fatalf("Unicode URL match = %v, err=%v", matched, err)
	}
}

func TestNormalizeScopeRejectsInvalidSchemaAndBounds(t *testing.T) {
	tests := []ScopeSpec{
		{Version: 2, Hostnames: []string{"example.com"}, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}},
		{Version: 1, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}},
		{Version: 1, Hostnames: []string{"example.com"}, Schemes: []string{"http"}, Paths: []string{"/"}},
		{Version: 1, Hostnames: []string{"example.com"}, Ports: []uint16{80}, Paths: []string{"/"}},
		{Version: 1, Hostnames: []string{"example.com"}, Ports: []uint16{80}, Schemes: []string{"http"}},
		{Version: 1, Hostnames: []string{"*.example.com"}, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}},
		{Version: 1, Hostnames: []string{"bad_name.example"}, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}},
		{Version: 1, Hostnames: []string{"example.com"}, Ports: []uint16{0}, Schemes: []string{"http"}, Paths: []string{"/"}},
		{Version: 1, Hostnames: []string{"example.com"}, Ports: []uint16{80}, Schemes: []string{"ftp"}, Paths: []string{"/"}},
	}
	for index, spec := range tests {
		if _, err := NormalizeScope(spec); err == nil {
			t.Errorf("case %d unexpectedly succeeded", index)
		} else if core.KindOf(err) != core.InvalidInput {
			t.Errorf("case %d error kind = %s, want %s", index, core.KindOf(err), core.InvalidInput)
		}
	}
	overlong := make([]string, maxCollectionEntries+1)
	if _, err := NormalizeScope(ScopeSpec{Version: 1, Hostnames: overlong, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}}); err == nil {
		t.Fatal("overlong collection unexpectedly succeeded")
	}
}

func TestNormalizeScopeRejectsPrivateCIDRUnlessAllowed(t *testing.T) {
	private := ScopeSpec{Version: 1, CIDRs: []string{"127.0.0.1/32"}, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}}
	if _, err := NormalizeScope(private); err == nil {
		t.Fatal("private scope unexpectedly succeeded")
	}
	private.AllowPrivate = true
	if _, err := NormalizeScope(private); err != nil {
		t.Fatalf("allow_private scope error = %v", err)
	}
	mapped := private
	mapped.CIDRs = []string{"::ffff:127.0.0.1/128"}
	normalized, err := NormalizeScope(mapped)
	if err != nil {
		t.Fatalf("mapped private scope error = %v", err)
	}
	if !reflect.DeepEqual(normalized.CIDRs, []string{"127.0.0.1/32"}) {
		t.Fatalf("mapped CIDR = %#v", normalized.CIDRs)
	}
}

func TestMatchURLExactHostPortSchemeAndPath(t *testing.T) {
	scope := testScope(t)
	tests := []struct {
		url   string
		match bool
	}{
		{"https://example.com/api/v1?q=1", true},
		{"http://EXAMPLE.com/api", true},
		{"https://example.com/apix", false},
		{"https://sub.example.com/api", false},
		{"https://example.com:444/api", false},
		{"https://203.0.113.7/api", true},
		{"https://203.0.114.7/api", false},
	}
	for _, test := range tests {
		target, matched, err := MatchURL(scope, test.url)
		if err != nil {
			t.Errorf("MatchURL(%q) error = %v", test.url, err)
			continue
		}
		if matched != test.match {
			t.Errorf("MatchURL(%q) matched = %v, want %v (target=%+v)", test.url, matched, test.match, target)
		}
	}
}

func TestMatchURLRejectsUnsafeForms(t *testing.T) {
	scope := testScope(t)
	for _, rawURL := range []string{
		"https://user:pass@example.com/api",
		"https://example.com/api#fragment",
		"https:example.com/api",
		"ftp://example.com/api",
		"https://example.com/%zz",
		"https://example.com/api/../secret",
		"https://example.com:0/api",
		"https://example.com:bad/api",
		"https://example.com\\@evil.example/api",
	} {
		if _, _, err := MatchURL(scope, rawURL); err == nil || core.KindOf(err) != core.InvalidInput {
			t.Errorf("MatchURL(%q) error = %v, want invalid input", rawURL, err)
		}
	}
}

func TestMatchURLMarksDNSValidationAndPrivatePolicy(t *testing.T) {
	scope := testScope(t)
	target, matched, err := MatchURL(scope, "https://example.com/api")
	if err != nil || !matched || !target.HostnameMatched || !target.DNSValidationRequired || target.CIDRMatched {
		t.Fatalf("hostname target = %+v, matched=%v, err=%v", target, matched, err)
	}
	local, err := NormalizeScope(ScopeSpec{Version: 1, CIDRs: []string{"127.0.0.1/32"}, Ports: []uint16{8080}, Schemes: []string{"http"}, Paths: []string{"/"}, AllowPrivate: true})
	if err != nil {
		t.Fatal(err)
	}
	target, matched, err = MatchURL(local, "http://127.0.0.1:8080/")
	if err != nil || !matched || !target.CIDRMatched || target.DNSValidationRequired {
		t.Fatalf("local target = %+v, matched=%v, err=%v", target, matched, err)
	}
}

func TestMatchURLRejectsPrivateIPByDefault(t *testing.T) {
	scope, err := NormalizeScope(ScopeSpec{Version: 1, Hostnames: []string{"example.com"}, CIDRs: []string{"203.0.113.0/24"}, Ports: []uint16{80}, Schemes: []string{"http"}, Paths: []string{"/"}})
	if err != nil {
		t.Fatal(err)
	}
	_, matched, err := MatchURL(scope, "http://127.0.0.1/")
	if err != nil || matched {
		t.Fatalf("private IP result = matched %v, err %v", matched, err)
	}
}

func TestNormalizeScopeDoesNotRetainCallerSlices(t *testing.T) {
	hosts := []string{"example.com"}
	ports := []uint16{80}
	spec := ScopeSpec{Version: 1, Hostnames: hosts, Ports: ports, Schemes: []string{"http"}, Paths: []string{"/"}}
	scope, err := NormalizeScope(spec)
	if err != nil {
		t.Fatal(err)
	}
	hosts[0], ports[0] = "evil.example", 443
	if scope.Hostnames[0] != "example.com" || scope.Ports[0] != 80 {
		t.Fatalf("normalized scope retained caller mutation: %+v", scope)
	}
	scope.Hostnames[0] = "changed.example"
	if scope.SHA256 == "" {
		t.Fatal("scope hash unexpectedly empty")
	}
}

func TestNoNetworkDependency(t *testing.T) {
	if ip := net.ParseIP("127.0.0.1"); ip == nil {
		t.Fatal("test IP did not parse")
	}
	scope := testScope(t)
	if _, matched, err := MatchURL(scope, "https://example.com/api"); err != nil || !matched {
		t.Fatalf("local static match failed: matched=%v err=%v", matched, err)
	}
}

func TestErrorIsStructured(t *testing.T) {
	_, _, err := MatchURL(testScope(t), "not a URL")
	if err == nil {
		t.Fatal("malformed URL unexpectedly succeeded")
	}
	var structured *core.Error
	if !errors.As(err, &structured) || structured.Kind != core.InvalidInput {
		t.Fatalf("error = %#v, want structured invalid-input error", err)
	}
}
