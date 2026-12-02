// Package scope validates and matches the static portion of a web scope.
//
// This package is deliberately side-effect free. It never resolves names,
// opens sockets, or sends requests. DNS and connection-time checks belong to
// the later active-web units.
package scope

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"golang.org/x/text/unicode/norm"
)

const (
	SchemaVersion = 1

	maxCollectionEntries = 64
	maxNameBytes         = 128
	maxHostnameBytes     = 253
	maxPathBytes         = 1024
	maxURLBytes          = 4096
	maxCanonicalJSON     = 16 * 1024
)

// ScopeSpec is the operator-supplied versioned scope definition.
type ScopeSpec struct {
	Version      int      `json:"version"`
	Name         string   `json:"name,omitempty"`
	Hostnames    []string `json:"hostnames"`
	CIDRs        []string `json:"cidrs"`
	Ports        []uint16 `json:"ports"`
	Schemes      []string `json:"schemes"`
	Paths        []string `json:"paths"`
	AllowPrivate bool     `json:"allow_private"`
}

// NormalizedScope is the canonical, validated scope. Its slices are owned by
// the returned value and are copied whenever a scope is normalized or exposed.
type NormalizedScope struct {
	Version      int      `json:"version"`
	Name         string   `json:"name,omitempty"`
	Hostnames    []string `json:"hostnames"`
	CIDRs        []string `json:"cidrs"`
	Ports        []uint16 `json:"ports"`
	Schemes      []string `json:"schemes"`
	Paths        []string `json:"paths"`
	AllowPrivate bool     `json:"allow_private"`
	SHA256       string   `json:"sha256"`
}

// NormalizedURL is a side-effect-free representation of a candidate URL.
// DNSValidationRequired is true when a hostname match still requires every
// resolver result to be checked against the scope's CIDRs by P07-U002.
type NormalizedURL struct {
	Scheme                string `json:"scheme"`
	Hostname              string `json:"hostname"`
	Port                  uint16 `json:"port"`
	Path                  string `json:"path"`
	IP                    net.IP `json:"ip,omitempty"`
	HostnameMatched       bool   `json:"hostname_matched"`
	CIDRMatched           bool   `json:"cidr_matched"`
	DNSValidationRequired bool   `json:"dns_validation_required"`
}

// NormalizeScope validates and canonicalizes an operator scope without any
// network or filesystem effects.
func NormalizeScope(spec ScopeSpec) (NormalizedScope, error) {
	if spec.Version != SchemaVersion {
		return NormalizedScope{}, invalid("scope.version", "unsupported scope schema version %d", spec.Version)
	}
	if len(spec.Name) > maxNameBytes {
		return NormalizedScope{}, invalid("scope.name", "name exceeds %d bytes", maxNameBytes)
	}
	if strings.TrimSpace(spec.Name) != spec.Name || containsControl(spec.Name) {
		return NormalizedScope{}, invalid("scope.name", "name must not have surrounding whitespace or control characters")
	}
	if err := validateCollectionCount("hostnames", len(spec.Hostnames)); err != nil {
		return NormalizedScope{}, err
	}
	if err := validateCollectionCount("cidrs", len(spec.CIDRs)); err != nil {
		return NormalizedScope{}, err
	}
	if err := validateCollectionCount("ports", len(spec.Ports)); err != nil {
		return NormalizedScope{}, err
	}
	if err := validateCollectionCount("schemes", len(spec.Schemes)); err != nil {
		return NormalizedScope{}, err
	}
	if err := validateCollectionCount("paths", len(spec.Paths)); err != nil {
		return NormalizedScope{}, err
	}
	if len(spec.Hostnames) == 0 && len(spec.CIDRs) == 0 {
		return NormalizedScope{}, invalid("scope.targets", "at least one hostname or CIDR is required")
	}
	if len(spec.Schemes) == 0 {
		return NormalizedScope{}, invalid("scope.schemes", "at least one scheme is required")
	}
	if len(spec.Ports) == 0 {
		return NormalizedScope{}, invalid("scope.ports", "at least one port is required")
	}
	if len(spec.Paths) == 0 {
		return NormalizedScope{}, invalid("scope.paths", "at least one path prefix is required")
	}

	hostnames, err := normalizeHostnames(spec.Hostnames)
	if err != nil {
		return NormalizedScope{}, err
	}
	cidrs, err := normalizeCIDRs(spec.CIDRs, spec.AllowPrivate)
	if err != nil {
		return NormalizedScope{}, err
	}
	ports, err := normalizePorts(spec.Ports)
	if err != nil {
		return NormalizedScope{}, err
	}
	schemes, err := normalizeSchemes(spec.Schemes)
	if err != nil {
		return NormalizedScope{}, err
	}
	paths, err := normalizePaths(spec.Paths)
	if err != nil {
		return NormalizedScope{}, err
	}

	normalized := NormalizedScope{
		Version:      SchemaVersion,
		Name:         spec.Name,
		Hostnames:    hostnames,
		CIDRs:        cidrs,
		Ports:        ports,
		Schemes:      schemes,
		Paths:        paths,
		AllowPrivate: spec.AllowPrivate,
	}
	canonical, err := json.Marshal(canonicalScope{
		Version:      normalized.Version,
		Name:         normalized.Name,
		Hostnames:    normalized.Hostnames,
		CIDRs:        normalized.CIDRs,
		Ports:        normalized.Ports,
		Schemes:      normalized.Schemes,
		Paths:        normalized.Paths,
		AllowPrivate: normalized.AllowPrivate,
	})
	if err != nil {
		return NormalizedScope{}, core.NewError(core.Internal, "scope.hash", "failed to encode canonical scope", err, false)
	}
	if len(canonical) > maxCanonicalJSON {
		return NormalizedScope{}, invalid("scope.hash", "canonical scope exceeds %d bytes", maxCanonicalJSON)
	}
	hash := sha256.Sum256(canonical)
	normalized.SHA256 = hex.EncodeToString(hash[:])
	return normalized, nil
}

// MatchURL parses and matches a URL against a normalized scope. A false
// result with nil error means the URL is well-formed but outside the scope.
// Malformed or unsafe URLs return a typed invalid-input error.
func MatchURL(scope NormalizedScope, rawURL string) (NormalizedURL, bool, error) {
	if len(rawURL) == 0 || len(rawURL) > maxURLBytes {
		return NormalizedURL{}, false, invalid("scope.url", "URL must be between 1 and %d bytes", maxURLBytes)
	}
	if containsControl(rawURL) || strings.ContainsRune(rawURL, '\x00') {
		return NormalizedURL{}, false, invalid("scope.url", "URL contains control characters")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return NormalizedURL{}, false, invalid("scope.url", "invalid URL: %v", err)
	}
	if !u.IsAbs() || u.Scheme == "" || u.Host == "" || u.Opaque != "" {
		return NormalizedURL{}, false, invalid("scope.url", "URL must be an absolute hierarchical URL")
	}
	if u.User != nil {
		return NormalizedURL{}, false, invalid("scope.url", "URL credentials are not allowed")
	}
	if u.Fragment != "" {
		return NormalizedURL{}, false, invalid("scope.url", "URL fragments are not allowed")
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return NormalizedURL{}, false, invalid("scope.url.scheme", "unsupported URL scheme %q", u.Scheme)
	}
	hostname := u.Hostname()
	if hostname == "" || strings.Contains(hostname, "%") {
		return NormalizedURL{}, false, invalid("scope.url.host", "URL host is empty or contains an unsupported zone")
	}
	port, err := urlPort(u, scheme)
	if err != nil {
		return NormalizedURL{}, false, err
	}
	escapedPath := u.EscapedPath()
	if escapedPath == "" {
		escapedPath = "/"
	}
	requestPath, err := normalizePath(escapedPath, "scope.url.path")
	if err != nil {
		return NormalizedURL{}, false, err
	}

	target := NormalizedURL{Scheme: scheme, Port: port, Path: requestPath}
	if ip := net.ParseIP(hostname); ip != nil {
		target.IP = append(net.IP(nil), canonicalIP(ip)...)
		target.Hostname = target.IP.String()
		if !scope.AllowPrivate && isDisallowedIP(target.IP) {
			return target, false, nil
		}
		target.CIDRMatched = matchCIDRs(scope.CIDRs, target.IP)
	} else {
		canonicalHost, err := normalizeHostname(hostname, "scope.url.host")
		if err != nil {
			return NormalizedURL{}, false, err
		}
		target.Hostname = canonicalHost
		target.HostnameMatched = containsString(scope.Hostnames, canonicalHost)
		target.DNSValidationRequired = target.HostnameMatched && len(scope.CIDRs) > 0
	}
	if !containsString(scope.Schemes, target.Scheme) || !containsUint16(scope.Ports, target.Port) {
		return target, false, nil
	}
	if !pathMatches(scope.Paths, target.Path) {
		return target, false, nil
	}
	matchedHost := target.HostnameMatched || target.CIDRMatched
	return target, matchedHost, nil
}

// NormalizeURL is a descriptive alias for MatchURL's parsing and matching
// operation. It is kept for callers that prefer an explicit operation name.
func NormalizeURL(scope NormalizedScope, rawURL string) (NormalizedURL, bool, error) {
	return MatchURL(scope, rawURL)
}

func normalizeHostnames(values []string) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for index, value := range values {
		canonical, err := normalizeHostname(value, fmt.Sprintf("scope.hostnames[%d]", index))
		if err != nil {
			return nil, err
		}
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	sort.Strings(result)
	return result, nil
}

func normalizeHostname(value, field string) (string, error) {
	if value == "" || len(value) > maxHostnameBytes {
		return "", invalid(field, "hostname must be between 1 and %d bytes", maxHostnameBytes)
	}
	if containsControl(value) || strings.ContainsAny(value, "*?[]/\\") {
		return "", invalid(field, "hostname contains unsupported characters")
	}
	if strings.HasSuffix(value, ".") {
		value = strings.TrimSuffix(value, ".")
	}
	if value == "" || strings.HasSuffix(value, ".") || net.ParseIP(value) != nil {
		return "", invalid(field, "hostname is empty, ambiguous, or an IP literal")
	}
	canonical, err := hostnameToASCII(value)
	if err != nil {
		return "", invalid(field, "invalid IDNA hostname: %v", err)
	}
	if len(canonical) == 0 || len(canonical) > maxHostnameBytes {
		return "", invalid(field, "canonical hostname exceeds %d bytes", maxHostnameBytes)
	}
	for _, label := range strings.Split(canonical, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return "", invalid(field, "hostname contains an invalid label")
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return "", invalid(field, "hostname contains an invalid ASCII character")
			}
		}
	}
	return canonical, nil
}

// hostnameToASCII implements the bounded lookup behavior needed by the scope
// boundary: Unicode labels are NFC-normalized, lower-cased, validated, and
// converted with RFC 3492 Punycode. It intentionally rejects characters that
// are not letters, marks, numbers, or the ASCII hostname punctuation allowed
// by this package; no display-name or wildcard behavior is accepted.
func hostnameToASCII(value string) (string, error) {
	labels := strings.Split(value, ".")
	for index, label := range labels {
		if label == "" {
			return "", fmt.Errorf("empty label at index %d", index)
		}
		label = norm.NFC.String(strings.ToLower(label))
		for _, r := range label {
			if r < 0x20 || r == 0x7f || unicode.IsSpace(r) || unicode.IsControl(r) {
				return "", fmt.Errorf("label contains whitespace or control character")
			}
			if r >= 0x80 && !(unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsNumber(r)) {
				return "", fmt.Errorf("label contains unsupported character")
			}
		}
		if isASCII(label) {
			labels[index] = label
			continue
		}
		encoded, err := punycodeEncode([]rune(label))
		if err != nil {
			return "", err
		}
		labels[index] = "xn--" + encoded
	}
	return strings.Join(labels, "."), nil
}

func isASCII(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] >= 0x80 {
			return false
		}
	}
	return true
}

func punycodeEncode(input []rune) (string, error) {
	const (
		base         = int64(36)
		initialN     = int64(128)
		initialBias  = int64(72)
		delimiter    = byte('-')
		maxCodePoint = int64(0x10ffff)
	)
	if len(input) == 0 {
		return "", fmt.Errorf("empty label")
	}
	var output strings.Builder
	h := int64(0)
	for _, r := range input {
		if r < 0 || int64(r) > maxCodePoint {
			return "", fmt.Errorf("invalid code point")
		}
		if r < 0x80 {
			output.WriteByte(byte(r))
			h++
		}
	}
	basic := h
	if basic > 0 && basic < int64(len(input)) {
		output.WriteByte(delimiter)
	}
	n, delta, bias := initialN, int64(0), initialBias
	for h < int64(len(input)) {
		m := int64(maxCodePoint)
		for _, r := range input {
			value := int64(r)
			if value >= n && value < m {
				m = value
			}
		}
		if m == maxCodePoint {
			return "", fmt.Errorf("no encodable code point")
		}
		if m-n > (1<<31-1-delta)/(h+1) {
			return "", fmt.Errorf("punycode delta overflow")
		}
		delta += (m - n) * (h + 1)
		n = m
		for _, r := range input {
			value := int64(r)
			if value < n {
				delta++
			} else if value == n {
				q := delta
				for k := base; ; k += base {
					threshold := threshold(k, bias)
					if q < threshold {
						break
					}
					output.WriteByte(digit(threshold + (q-threshold)%(base-threshold)))
					q = (q - threshold) / (base - threshold)
				}
				output.WriteByte(digit(q))
				bias = adapt(delta, h+1, h == basic)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return output.String(), nil
}

func threshold(k, bias int64) int64 {
	const tMin, tMax = int64(1), int64(26)
	if k <= bias+tMin {
		return tMin
	}
	if k >= bias+tMax {
		return tMax
	}
	return k - bias
}

func digit(value int64) byte {
	if value < 26 {
		return byte('a' + value)
	}
	return byte('0' + value - 26)
}

func adapt(delta, points int64, first bool) int64 {
	const base, tMin, tMax = int64(36), int64(1), int64(26)
	if first {
		delta /= 700
	} else {
		delta /= 2
	}
	delta += delta / points
	result := int64(0)
	for delta > ((base-tMin)*tMax)/2 {
		delta /= base - tMin
		result += base
	}
	return result + ((base-tMin+1)*delta)/(delta+tMax)
}

func normalizeCIDRs(values []string, allowPrivate bool) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for index, value := range values {
		ip, network, err := net.ParseCIDR(value)
		if err != nil {
			return nil, invalid(fmt.Sprintf("scope.cidrs[%d]", index), "invalid CIDR: %v", err)
		}
		canonical, err := canonicalNetwork(ip, network, fmt.Sprintf("scope.cidrs[%d]", index))
		if err != nil {
			return nil, err
		}
		if !allowPrivate && networkContainsDisallowed(canonical) {
			return nil, invalid(fmt.Sprintf("scope.cidrs[%d]", index), "private or local address range requires allow_private=true")
		}
		key := canonical.String()
		if _, ok := seen[key]; ok {
			continue
		}
		seen[key] = struct{}{}
		result = append(result, key)
	}
	sort.Slice(result, func(i, j int) bool {
		_, a, _ := net.ParseCIDR(result[i])
		_, b, _ := net.ParseCIDR(result[j])
		abits := 128
		bbits := 128
		if a.IP.To4() != nil {
			abits = 32
		}
		if b.IP.To4() != nil {
			bbits = 32
		}
		if abits != bbits {
			return abits < bbits
		}
		return result[i] < result[j]
	})
	return result, nil
}

func canonicalNetwork(ip net.IP, network *net.IPNet, field string) (*net.IPNet, error) {
	if ip4 := ip.To4(); ip4 != nil {
		ones, bits := network.Mask.Size()
		if bits == 128 {
			if ones < 96 {
				return nil, invalid(field, "IPv4-mapped IPv6 CIDR has an ambiguous prefix")
			}
			return &net.IPNet{IP: append(net.IP(nil), ip4...), Mask: net.CIDRMask(ones-96, 32)}, nil
		}
		return &net.IPNet{IP: append(net.IP(nil), network.IP.To4()...), Mask: net.CIDRMask(ones, 32)}, nil
	}
	if len(network.IP) != net.IPv6len {
		return nil, invalid(field, "CIDR has an invalid address family")
	}
	return &net.IPNet{IP: append(net.IP(nil), network.IP.To16()...), Mask: append(net.IPMask(nil), network.Mask...)}, nil
}

func normalizePorts(values []uint16) ([]uint16, error) {
	result := append([]uint16(nil), values...)
	for index, port := range result {
		if port == 0 {
			return nil, invalid(fmt.Sprintf("scope.ports[%d]", index), "port must be between 1 and 65535")
		}
	}
	sort.Slice(result, func(i, j int) bool { return result[i] < result[j] })
	return dedupeUint16(result), nil
}

func normalizeSchemes(values []string) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for index, value := range values {
		if containsControl(value) || strings.TrimSpace(value) != value {
			return nil, invalid(fmt.Sprintf("scope.schemes[%d]", index), "scheme contains whitespace or control characters")
		}
		canonical := strings.ToLower(value)
		if canonical != "http" && canonical != "https" {
			return nil, invalid(fmt.Sprintf("scope.schemes[%d]", index), "only http and https are supported")
		}
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	sort.Strings(result)
	return result, nil
}

func normalizePaths(values []string) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for index, value := range values {
		canonical, err := normalizePath(value, fmt.Sprintf("scope.paths[%d]", index))
		if err != nil {
			return nil, err
		}
		if _, ok := seen[canonical]; ok {
			continue
		}
		seen[canonical] = struct{}{}
		result = append(result, canonical)
	}
	sort.Slice(result, func(i, j int) bool {
		if len(result[i]) != len(result[j]) {
			return len(result[i]) < len(result[j])
		}
		return result[i] < result[j]
	})
	return result, nil
}

func normalizePath(value, field string) (string, error) {
	if value == "" || len(value) > maxPathBytes || !strings.HasPrefix(value, "/") {
		return "", invalid(field, "path must start with / and be at most %d bytes", maxPathBytes)
	}
	if strings.ContainsRune(value, '\\') || strings.ContainsRune(value, '\x00') || containsControl(value) {
		return "", invalid(field, "path contains a control or backslash")
	}
	for index := 0; index < len(value); index++ {
		if value[index] == '%' {
			if index+2 >= len(value) || !isHex(value[index+1]) || !isHex(value[index+2]) {
				return "", invalid(field, "path contains a malformed escape")
			}
			index += 2
		}
	}
	for _, segment := range strings.Split(value, "/") {
		if segment == ".." {
			return "", invalid(field, "path traversal segments are not allowed")
		}
	}
	clean := path.Clean(value)
	if clean == "." {
		clean = "/"
	}
	if !strings.HasPrefix(clean, "/") {
		return "", invalid(field, "normalized path must start with /")
	}
	return clean, nil
}

func urlPort(u *url.URL, scheme string) (uint16, error) {
	port := u.Port()
	if port == "" {
		if scheme == "http" {
			return 80, nil
		}
		return 443, nil
	}
	value, err := strconv.ParseUint(port, 10, 16)
	if err != nil || value == 0 {
		return 0, invalid("scope.url.port", "URL port must be between 1 and 65535")
	}
	return uint16(value), nil
}

func pathMatches(prefixes []string, candidate string) bool {
	for _, prefix := range prefixes {
		if prefix == "/" || candidate == prefix || strings.HasPrefix(candidate, prefix+"/") {
			return true
		}
	}
	return false
}

func matchCIDRs(cidrs []string, ip net.IP) bool {
	for _, value := range cidrs {
		_, network, err := net.ParseCIDR(value)
		if err == nil && network.Contains(ip) {
			return true
		}
	}
	return false
}

func networkContainsDisallowed(network *net.IPNet) bool {
	for _, candidate := range disallowedRepresentatives(network.IP.To4() != nil) {
		if network.Contains(candidate) {
			return true
		}
	}
	return false
}

func disallowedRepresentatives(ipv4 bool) []net.IP {
	if ipv4 {
		return []net.IP{
			net.ParseIP("0.0.0.0"), net.ParseIP("10.0.0.0"),
			net.ParseIP("127.0.0.1"), net.ParseIP("169.254.0.0"), net.ParseIP("172.16.0.0"),
			net.ParseIP("192.168.0.0"), net.ParseIP("224.0.0.0"),
		}
	}
	return []net.IP{
		net.ParseIP("::"), net.ParseIP("::1"), net.ParseIP("fc00::"),
		net.ParseIP("fe80::"), net.ParseIP("ff00::"),
	}
}

func isDisallowedIP(ip net.IP) bool {
	return ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
}

func canonicalIP(ip net.IP) net.IP {
	if ip4 := ip.To4(); ip4 != nil {
		return append(net.IP(nil), ip4...)
	}
	return append(net.IP(nil), ip.To16()...)
}

func validateCollectionCount(field string, count int) error {
	if count > maxCollectionEntries {
		return invalid("scope."+field, "collection exceeds %d entries", maxCollectionEntries)
	}
	return nil
}

func containsString(values []string, target string) bool {
	index := sort.SearchStrings(values, target)
	return index < len(values) && values[index] == target
}

func containsUint16(values []uint16, target uint16) bool {
	index := sort.Search(len(values), func(index int) bool { return values[index] >= target })
	return index < len(values) && values[index] == target
}

func dedupeUint16(values []uint16) []uint16 {
	if len(values) < 2 {
		return values
	}
	result := values[:1]
	for _, value := range values[1:] {
		if value != result[len(result)-1] {
			result = append(result, value)
		}
	}
	return result
}

func containsControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isHex(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func invalid(operation, format string, args ...any) error {
	return core.NewError(core.InvalidInput, operation, fmt.Sprintf(format, args...), nil, false)
}

type canonicalScope struct {
	Version      int      `json:"version"`
	Name         string   `json:"name,omitempty"`
	Hostnames    []string `json:"hostnames"`
	CIDRs        []string `json:"cidrs"`
	Ports        []uint16 `json:"ports"`
	Schemes      []string `json:"schemes"`
	Paths        []string `json:"paths"`
	AllowPrivate bool     `json:"allow_private"`
}
