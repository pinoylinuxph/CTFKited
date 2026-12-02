package scope

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	defaultHTTPRequests       = 20
	hardHTTPRequests          = 100
	defaultHTTPHeaderBytes    = 64 << 10
	hardHTTPHeaderBytes       = 1 << 20
	defaultHTTPBodyBytes      = 1 << 20
	hardHTTPBodyBytes         = 32 << 20
	defaultHTTPTotalBodyBytes = 4 << 20
	hardHTTPTotalBodyBytes    = 64 << 20
	maxHTTPHeaderValues       = 32
	maxHTTPHeaderValueBytes   = 4096
)

// RequestLimits bounds one native HTTP operation. Zero values select the
// conservative defaults; negative or over-ceiling values are rejected.
type RequestLimits struct {
	MaxRequests       int
	MaxHeaderBytes    int64
	MaxBodyBytes      int64
	MaxTotalBodyBytes int64
	MaxRedirectHops   int
}

// ClientConfig contains immutable dependencies for one scoped HTTP client.
// Resolver and Dialer are the P07-U002 capability boundaries; callers cannot
// inject an unrestricted net/http client or transport.
type ClientConfig struct {
	Scope    NormalizedScope
	Resolver Resolver
	Dialer   Dialer
	Limits   RequestLimits
}

// ResponseEvidence is the bounded response projection returned by Client.
// Body is transient input for a later parser and must never be logged or
// persisted as sanitized evidence by this package.
type ResponseEvidence struct {
	SafeURL           string
	StatusCode        int
	ContentType       string
	ContentLength     int64
	HeaderBytes       int64
	BodyBytesCaptured int64
	BodySHA256        string
	BodyHashComplete  bool
	BodyTruncated     bool
	Elapsed           time.Duration
	RequestCount      int
	RedirectChain     []string
	SanitizedHeaders  map[string][]string
	Body              []byte
}

// Client performs one bounded, read-only native HTTP operation.
type Client struct {
	scope    NormalizedScope
	resolver Resolver
	dialer   Dialer
	limits   RequestLimits

	// roundTripper is intentionally unexported and used only by same-package
	// deterministic tests. Production callers always use scopedTransport.
	roundTripper http.RoundTripper
}

// NewClient validates dependencies and limits without DNS, socket, HTTP, or
// filesystem effects.
func NewClient(config ClientConfig) (*Client, error) {
	if config.Resolver == nil {
		return nil, invalid("scope.http.config", "resolver must not be nil")
	}
	if config.Dialer == nil {
		return nil, invalid("scope.http.config", "dialer must not be nil")
	}
	limits, err := normalizeRequestLimits(config.Limits)
	if err != nil {
		return nil, err
	}
	return &Client{
		scope:    cloneScope(config.Scope),
		resolver: config.Resolver,
		dialer:   config.Dialer,
		limits:   limits,
	}, nil
}

// Do sends one bounded GET to target. The context must carry a deadline so
// callers cannot accidentally create an unbounded active operation.
func (client *Client) Do(ctx context.Context, target NormalizedURL) (result ResponseEvidence, resultErr error) {
	started := time.Now()
	defer func() { result.Elapsed = time.Since(started) }()
	if client == nil {
		return ResponseEvidence{}, invalid("scope.http", "client must not be nil")
	}
	if ctx == nil {
		return ResponseEvidence{}, invalid("scope.http", "context must not be nil")
	}
	if _, ok := ctx.Deadline(); !ok {
		return ResponseEvidence{}, invalid("scope.http", "context deadline is required")
	}
	if err := ctx.Err(); err != nil {
		return ResponseEvidence{}, contextFailure("scope.http", err)
	}

	initial, matched, err := client.matchTarget(target)
	if err != nil {
		return ResponseEvidence{}, err
	}
	if !matched {
		return ResponseEvidence{}, scopeFailure("scope.http", "target is outside the approved scope")
	}

	state := httpOperation{
		client:       client,
		active:       initial,
		seen:         map[string]struct{}{RedirectKey(initial): {}},
		redirects:    []string{safeURL(initial)},
		requestsLeft: client.limits.MaxRequests,
	}
	currentURL := requestURL(initial)
	transport := client.scopedTransport(&state.active)
	if client.roundTripper != nil {
		transport = client.roundTripper
	}
	for {
		if state.totalBodyBytes >= client.limits.MaxTotalBodyBytes {
			return state.evidence, core.NewError(core.PartialAnalysis, "scope.http.body", "aggregate response body limit reached", nil, false)
		}
		if err := state.consumeRequest(ctx); err != nil {
			return state.evidence, err
		}
		request, err := newGETRequest(ctx, currentURL)
		if err != nil {
			return state.evidence, err
		}
		response, err := transport.RoundTrip(request)
		if err != nil {
			if response != nil && response.Body != nil {
				_ = response.Body.Close()
			}
			if structured, ok := core.AsError(err); ok {
				return state.evidence, structured
			}
			if ctxErr := ctx.Err(); ctxErr != nil {
				return state.evidence, contextFailure("scope.http", ctxErr)
			}
			return state.evidence, core.NewError(core.ToolExecution, "scope.http", "HTTP request failed", err, true)
		}
		if response == nil || response.Body == nil {
			return state.evidence, core.NewError(core.ToolExecution, "scope.http.response", "HTTP response was incomplete", nil, false)
		}
		if response.StatusCode < 100 || response.StatusCode > 999 {
			_ = response.Body.Close()
			return state.evidence, core.NewError(core.Parser, "scope.http.response", "HTTP response status is invalid", nil, false)
		}
		state.evidence = ResponseEvidence{
			SafeURL:          safeURL(state.active),
			StatusCode:       response.StatusCode,
			ContentType:      boundedHeaderValue(response.Header.Get("Content-Type")),
			ContentLength:    response.ContentLength,
			HeaderBytes:      headerBytes(response.Header),
			RequestCount:     state.requestCount,
			RedirectChain:    append([]string(nil), state.redirects...),
			SanitizedHeaders: sanitizeHeaders(response.Header),
		}
		if state.evidence.HeaderBytes > client.limits.MaxHeaderBytes {
			_ = response.Body.Close()
			return state.evidence, core.NewError(core.PartialAnalysis, "scope.http.headers", "response headers exceed the configured limit", nil, false)
		}
		remaining := client.limits.MaxTotalBodyBytes - state.totalBodyBytes
		if remaining <= 0 {
			_ = response.Body.Close()
			return state.evidence, core.NewError(core.PartialAnalysis, "scope.http.body", "aggregate response body limit reached", nil, false)
		}
		captureLimit := client.limits.MaxBodyBytes
		if remaining < captureLimit {
			captureLimit = remaining
		}
		body, truncated, readErr := readBoundedBody(ctx, response.Body, captureLimit)
		_ = response.Body.Close()
		state.totalBodyBytes += int64(len(body))
		state.evidence.Body = body
		state.evidence.BodyBytesCaptured = int64(len(body))
		state.evidence.BodyTruncated = truncated
		digest := sha256.Sum256(body)
		state.evidence.BodySHA256 = hex.EncodeToString(digest[:])
		state.evidence.BodyHashComplete = !truncated && (response.ContentLength < 0 || response.ContentLength <= int64(len(body)))
		if readErr != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return state.evidence, contextFailure("scope.http.body", ctxErr)
			}
			return state.evidence, core.NewError(core.PartialAnalysis, "scope.http.body", "response body could not be read completely", readErr, true)
		}
		if truncated {
			return state.evidence, core.NewError(core.PartialAnalysis, "scope.http.body", "response body exceeds the configured limit", nil, false)
		}
		location := response.Header.Get("Location")
		if !isHTTPRedirect(response.StatusCode) || location == "" {
			return state.evidence, nil
		}
		if state.redirectHops >= client.limits.MaxRedirectHops {
			return state.evidence, core.NewError(core.ScopeViolation, "scope.http.redirect", "redirect hop limit exceeded", nil, false)
		}
		resolved, err := resolveRedirectURL(currentURL, location)
		if err != nil {
			return state.evidence, err
		}
		next, follow, err := ValidateRedirect(client.scope, currentURL, resolved.String(), state.redirectHops, state.seen)
		if err != nil {
			return state.evidence, err
		}
		if !follow {
			return state.evidence, core.NewError(core.ScopeViolation, "scope.http.redirect", "redirect location is empty", nil, false)
		}
		state.active = next
		state.redirectHops++
		state.redirects = append(state.redirects, safeURL(next))
		currentURL = resolved.String()
	}
}

type httpOperation struct {
	client         *Client
	active         NormalizedURL
	seen           map[string]struct{}
	redirects      []string
	requestCount   int
	requestsLeft   int
	redirectHops   int
	totalBodyBytes int64
	evidence       ResponseEvidence
}

func (operation *httpOperation) consumeRequest(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return contextFailure("scope.http.request", err)
	}
	if operation.requestsLeft <= 0 {
		return core.NewError(core.PartialAnalysis, "scope.http.request", "HTTP request budget exhausted", nil, false)
	}
	operation.requestsLeft--
	operation.requestCount++
	return nil
}

func newGETRequest(ctx context.Context, rawURL string) (*http.Request, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, invalid("scope.http.request", "failed to construct the request")
	}
	request.Header.Set("Accept", "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.1")
	request.Header.Set("User-Agent", "ctfkited/1")
	return request, nil
}

func resolveRedirectURL(baseURL, location string) (*url.URL, error) {
	base, err := url.Parse(baseURL)
	if err != nil || !base.IsAbs() || base.Host == "" {
		return nil, invalid("scope.http.redirect", "current URL is not a valid absolute URL")
	}
	parsed, err := url.Parse(location)
	if err != nil {
		return nil, invalid("scope.http.redirect", "redirect location is malformed")
	}
	return base.ResolveReference(parsed), nil
}

func isHTTPRedirect(status int) bool {
	switch status {
	case http.StatusMovedPermanently, http.StatusFound, http.StatusSeeOther, http.StatusTemporaryRedirect, http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func (client *Client) matchTarget(target NormalizedURL) (NormalizedURL, bool, error) {
	raw := requestURL(target)
	matched, ok, err := MatchURL(client.scope, raw)
	if err != nil {
		return NormalizedURL{}, false, err
	}
	if !ok {
		return matched, false, nil
	}
	if target.Hostname != matched.Hostname || target.Port != matched.Port || target.Scheme != matched.Scheme || target.Path != matched.Path {
		return NormalizedURL{}, false, invalid("scope.http.target", "target is not a canonical normalized URL")
	}
	return matched, true, nil
}

func (client *Client) scopedTransport(active *NormalizedURL) http.RoundTripper {
	return &http.Transport{
		Proxy:                  nil,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: client.limits.MaxHeaderBytes,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			if active == nil {
				return nil, invalid("scope.http.dial", "active target is missing")
			}
			if active.IP != nil {
				validated := ValidatedAddresses{
					Hostname:  active.Hostname,
					Port:      active.Port,
					Addresses: []net.IP{append(net.IP(nil), active.IP...)},
					ScopeHash: client.scope.SHA256,
				}
				connection, _, err := DialValidated(ctx, client.dialer, validated)
				return connection, err
			}
			connection, _, err := ResolveAndDial(ctx, client.resolver, client.dialer, client.scope, *active)
			return connection, err
		},
	}
}

func normalizeRequestLimits(limits RequestLimits) (RequestLimits, error) {
	if limits.MaxRequests == 0 {
		limits.MaxRequests = defaultHTTPRequests
	}
	if limits.MaxHeaderBytes == 0 {
		limits.MaxHeaderBytes = defaultHTTPHeaderBytes
	}
	if limits.MaxBodyBytes == 0 {
		limits.MaxBodyBytes = defaultHTTPBodyBytes
	}
	if limits.MaxTotalBodyBytes == 0 {
		limits.MaxTotalBodyBytes = defaultHTTPTotalBodyBytes
	}
	if limits.MaxRedirectHops == 0 {
		limits.MaxRedirectHops = MaxRedirectHops()
	}
	if limits.MaxRequests < 1 || limits.MaxRequests > hardHTTPRequests {
		return RequestLimits{}, invalid("scope.http.limits", "request limit is outside the supported range")
	}
	if limits.MaxHeaderBytes < 1 || limits.MaxHeaderBytes > hardHTTPHeaderBytes {
		return RequestLimits{}, invalid("scope.http.limits", "header limit is outside the supported range")
	}
	if limits.MaxBodyBytes < 1 || limits.MaxBodyBytes > hardHTTPBodyBytes {
		return RequestLimits{}, invalid("scope.http.limits", "body limit is outside the supported range")
	}
	if limits.MaxTotalBodyBytes < 1 || limits.MaxTotalBodyBytes > hardHTTPTotalBodyBytes || limits.MaxTotalBodyBytes < limits.MaxBodyBytes {
		return RequestLimits{}, invalid("scope.http.limits", "aggregate body limit is outside the supported range")
	}
	if limits.MaxRedirectHops < 1 || limits.MaxRedirectHops > MaxRedirectHops() {
		return RequestLimits{}, invalid("scope.http.limits", "redirect limit is outside the supported range")
	}
	return limits, nil
}

func readBoundedBody(ctx context.Context, reader io.Reader, limit int64) ([]byte, bool, error) {
	limited := io.LimitReader(reader, limit+1)
	body, err := io.ReadAll(contextReader{ctx: ctx, reader: limited})
	if int64(len(body)) > limit {
		return body[:limit], true, nil
	}
	return body, false, err
}

type contextReader struct {
	ctx    context.Context
	reader io.Reader
}

func (reader contextReader) Read(buffer []byte) (int, error) {
	if err := reader.ctx.Err(); err != nil {
		return 0, err
	}
	return reader.reader.Read(buffer)
}

func sanitizeHeaders(headers http.Header) map[string][]string {
	result := make(map[string][]string)
	keys := make([]string, 0, len(headers))
	for key := range headers {
		keys = append(keys, http.CanonicalHeaderKey(key))
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, exists := result[key]; exists {
			continue
		}
		if key == "Location" {
			continue
		}
		var values []string
		for rawKey, rawValues := range headers {
			if http.CanonicalHeaderKey(rawKey) == key {
				values = append(values, rawValues...)
			}
		}
		if len(values) > maxHTTPHeaderValues {
			values = values[:maxHTTPHeaderValues]
		}
		if sensitiveHeader(key) {
			result[key] = []string{"[REDACTED]"}
			continue
		}
		clean := make([]string, 0, len(values))
		for _, value := range values {
			clean = append(clean, boundedHeaderValue(value))
		}
		result[key] = clean
	}
	return result
}

func sensitiveHeader(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "authorization" || name == "proxy-authorization" || name == "cookie" || name == "set-cookie" {
		return true
	}
	for _, part := range []string{"token", "secret", "password", "credential", "api-key", "apikey"} {
		if strings.Contains(name, part) {
			return true
		}
	}
	return false
}

func boundedHeaderValue(value string) string {
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, value)
	value = strings.TrimSpace(value)
	if len(value) > maxHTTPHeaderValueBytes {
		return value[:maxHTTPHeaderValueBytes]
	}
	return value
}

func headerBytes(headers http.Header) int64 {
	var total int64
	for key, values := range headers {
		total += int64(len(key) + 2)
		for _, value := range values {
			total += int64(len(value) + 2)
		}
	}
	return total
}

func requestURL(target NormalizedURL) string {
	host := target.Hostname
	if target.IP != nil {
		host = target.IP.String()
	}
	return (&url.URL{
		Scheme: target.Scheme,
		Host:   net.JoinHostPort(host, strconv.Itoa(int(target.Port))),
		Path:   target.Path,
	}).String()
}

func safeURL(target NormalizedURL) string {
	return requestURL(target)
}

func cloneScope(scope NormalizedScope) NormalizedScope {
	scope.Hostnames = append([]string(nil), scope.Hostnames...)
	scope.CIDRs = append([]string(nil), scope.CIDRs...)
	scope.Ports = append([]uint16(nil), scope.Ports...)
	scope.Schemes = append([]string(nil), scope.Schemes...)
	scope.Paths = append([]string(nil), scope.Paths...)
	return scope
}
