package scope

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

type fakeHTTPRoundTripper struct {
	mu        sync.Mutex
	responses []*http.Response
	err       error
	requests  []*http.Request
}

type responseErrorRoundTripper struct {
	response *http.Response
	err      error
}

func (transport *responseErrorRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return transport.response, transport.err
}

func (transport *fakeHTTPRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.requests = append(transport.requests, request.Clone(request.Context()))
	if transport.err != nil {
		return nil, transport.err
	}
	if len(transport.responses) == 0 {
		return nil, errors.New("no fake response")
	}
	response := transport.responses[0]
	transport.responses = transport.responses[1:]
	response.Request = request
	return response, nil
}

type trackingBody struct {
	reader io.Reader
	closed bool
	mu     sync.Mutex
}

func (body *trackingBody) Read(buffer []byte) (int, error) { return body.reader.Read(buffer) }

func (body *trackingBody) Close() error {
	body.mu.Lock()
	body.closed = true
	body.mu.Unlock()
	return nil
}

func (body *trackingBody) wasClosed() bool {
	body.mu.Lock()
	defer body.mu.Unlock()
	return body.closed
}

type contextBody struct {
	ctx     context.Context
	started chan struct{}
	once    sync.Once
}

func (body *contextBody) Read(_ []byte) (int, error) {
	if body.started != nil {
		body.once.Do(func() { close(body.started) })
	}
	<-body.ctx.Done()
	return 0, body.ctx.Err()
}

func (*contextBody) Close() error { return nil }

type blockingResolver struct {
	started chan struct{}
}

func (resolver *blockingResolver) LookupIP(ctx context.Context, _ string) ([]net.IP, error) {
	close(resolver.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

type blockingDialer struct {
	started chan struct{}
}

func (dialer *blockingDialer) DialContext(ctx context.Context, _, _ string) (net.Conn, error) {
	close(dialer.started)
	<-ctx.Done()
	return nil, ctx.Err()
}

type blockingRoundTripper struct {
	started chan struct{}
}

func (transport *blockingRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	close(transport.started)
	<-request.Context().Done()
	return nil, request.Context().Err()
}

type cancelOnCloseBody struct {
	reader io.Reader
	cancel context.CancelFunc
}

func (body *cancelOnCloseBody) Read(buffer []byte) (int, error) { return body.reader.Read(buffer) }

func (body *cancelOnCloseBody) Close() error {
	body.cancel()
	return nil
}

func httpTestClient(t *testing.T, limits RequestLimits) (*Client, NormalizedScope, NormalizedURL, *fakeResolver, *fakeDialer) {
	t.Helper()
	sc, err := NormalizeScope(ScopeSpec{
		Version:   1,
		Hostnames: []string{"challenge.test"},
		CIDRs:     []string{"203.0.113.0/24"},
		Ports:     []uint16{80},
		Schemes:   []string{"http"},
		Paths:     []string{"/"},
	})
	if err != nil {
		t.Fatalf("NormalizeScope() error = %v", err)
	}
	target, matched, err := MatchURL(sc, "http://challenge.test/")
	if err != nil || !matched {
		t.Fatalf("MatchURL() target=%+v matched=%v err=%v", target, matched, err)
	}
	resolver := &fakeResolver{addresses: []net.IP{net.ParseIP("203.0.113.1")}}
	dialer := &fakeDialer{}
	client, err := NewClient(ClientConfig{Scope: sc, Resolver: resolver, Dialer: dialer, Limits: limits})
	if err != nil {
		t.Fatalf("NewClient() error = %v", err)
	}
	return client, sc, target, resolver, dialer
}

func newHTTPResponse(status int, headers http.Header, body io.ReadCloser) *http.Response {
	if headers == nil {
		headers = make(http.Header)
	}
	return &http.Response{StatusCode: status, Header: headers, Body: body, ContentLength: -1}
}

func TestHTTPClientValidationAndDeadline(t *testing.T) {
	resolver := &fakeResolver{}
	dialer := &fakeDialer{}
	if _, err := NewClient(ClientConfig{Resolver: resolver, Dialer: dialer, Limits: RequestLimits{MaxBodyBytes: -1}}); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("invalid limit error = %v, want invalid input", err)
	}
	client, sc, target, _, _ := httpTestClient(t, RequestLimits{})
	client.roundTripper = &fakeHTTPRoundTripper{responses: []*http.Response{newHTTPResponse(200, nil, io.NopCloser(strings.NewReader("ok")))}}
	if _, err := client.Do(context.Background(), target); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("missing deadline error = %v, want invalid input", err)
	}
	outOfScope, matched, err := MatchURL(sc, "http://other.test/")
	if err != nil || matched {
		t.Fatalf("out-of-scope target = %+v matched=%v err=%v", outOfScope, matched, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := client.Do(ctx, outOfScope); err == nil || core.KindOf(err) != core.ScopeViolation {
		t.Fatalf("out-of-scope Do error = %v, want scope violation", err)
	}
}

func TestHTTPGetPolicyAndSanitizedEvidence(t *testing.T) {
	client, _, target, _, _ := httpTestClient(t, RequestLimits{})
	body := &trackingBody{reader: strings.NewReader("hello")}
	response := newHTTPResponse(200, http.Header{
		"Content-Type":  []string{"text/plain"},
		"Authorization": []string{"Bearer secret"},
		"Cookie":        []string{"session=secret"},
		"Set-Cookie":    []string{"session=secret; HttpOnly"},
		"X-Api-Key":     []string{"key-secret"},
		"X-Note":        []string{"safe"},
		"Location":      []string{"http://challenge.test/secret?token=secret"},
	}, body)
	transport := &fakeHTTPRoundTripper{responses: []*http.Response{response}}
	client.roundTripper = transport
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	evidence, err := client.Do(ctx, target)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	if len(transport.requests) != 1 || transport.requests[0].Method != http.MethodGet || transport.requests[0].Body != nil {
		t.Fatalf("request policy = %#v", transport.requests)
	}
	for _, name := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
		if got := transport.requests[0].Header.Get(name); got != "" {
			t.Fatalf("request contains %s=%q", name, got)
		}
	}
	if evidence.SafeURL != "http://challenge.test:80/" || string(evidence.Body) != "hello" || evidence.BodyTruncated || !evidence.BodyHashComplete || evidence.Elapsed <= 0 || !body.wasClosed() {
		t.Fatalf("evidence = %+v closed=%v", evidence, body.wasClosed())
	}
	if evidence.SanitizedHeaders["Authorization"][0] != "[REDACTED]" || evidence.SanitizedHeaders["Cookie"][0] != "[REDACTED]" || evidence.SanitizedHeaders["Set-Cookie"][0] != "[REDACTED]" || evidence.SanitizedHeaders["X-Api-Key"][0] != "[REDACTED]" || evidence.SanitizedHeaders["X-Note"][0] != "safe" {
		t.Fatalf("sanitized headers = %#v", evidence.SanitizedHeaders)
	}
	if _, present := evidence.SanitizedHeaders["Location"]; present {
		t.Fatalf("sanitized evidence retained raw Location: %#v", evidence.SanitizedHeaders)
	}
}

func TestHTTPRedirectsStayScopedAndQueriesDoNotEnterEvidence(t *testing.T) {
	client, _, target, _, _ := httpTestClient(t, RequestLimits{MaxRequests: 3})
	transport := &fakeHTTPRoundTripper{responses: []*http.Response{
		newHTTPResponse(http.StatusFound, http.Header{"Location": []string{"http://challenge.test/next?token=secret"}}, io.NopCloser(strings.NewReader("redirect"))),
		newHTTPResponse(http.StatusOK, nil, io.NopCloser(strings.NewReader("final"))),
	}}
	client.roundTripper = transport
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	evidence, err := client.Do(ctx, target)
	if err != nil {
		t.Fatalf("Do() error = %v", err)
	}
	if len(transport.requests) != 2 || evidence.RequestCount != 2 || len(evidence.RedirectChain) != 2 {
		t.Fatalf("redirect evidence requests=%d count=%d chain=%v", len(transport.requests), evidence.RequestCount, evidence.RedirectChain)
	}
	if strings.Contains(evidence.SafeURL, "secret") || strings.Contains(evidence.RedirectChain[1], "secret") || transport.requests[1].URL.RawQuery != "token=secret" {
		t.Fatalf("query handling safe=%q chain=%v request=%q", evidence.SafeURL, evidence.RedirectChain, transport.requests[1].URL.RawQuery)
	}
}

func TestHTTPRedirectScopeAndBudgetFailures(t *testing.T) {
	tests := []struct {
		name   string
		limits RequestLimits
		loc    string
		kind   core.Kind
	}{
		{name: "budget", limits: RequestLimits{MaxRequests: 1}, loc: "http://challenge.test/next", kind: core.PartialAnalysis},
		{name: "scope", limits: RequestLimits{MaxRequests: 2}, loc: "http://evil.test/", kind: core.ScopeViolation},
		{name: "credentials", limits: RequestLimits{MaxRequests: 2}, loc: "http://user:pass@challenge.test/", kind: core.InvalidInput},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, _, target, _, _ := httpTestClient(t, test.limits)
			transport := &fakeHTTPRoundTripper{responses: []*http.Response{
				newHTTPResponse(http.StatusFound, http.Header{"Location": []string{test.loc}}, io.NopCloser(strings.NewReader("redirect"))),
			}}
			client.roundTripper = transport
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := client.Do(ctx, target); err == nil || core.KindOf(err) != test.kind {
				t.Fatalf("Do() error = %v, want %s", err, test.kind)
			}
			if len(transport.requests) != 1 {
				t.Fatalf("requests = %d, want one", len(transport.requests))
			}
		})
	}
}

func TestHTTPBodyAndAggregateLimitsCloseBodies(t *testing.T) {
	client, _, target, _, _ := httpTestClient(t, RequestLimits{MaxBodyBytes: 3, MaxTotalBodyBytes: 3})
	body := &trackingBody{reader: strings.NewReader("123456")}
	transport := &fakeHTTPRoundTripper{responses: []*http.Response{newHTTPResponse(200, nil, body)}}
	client.roundTripper = transport
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	evidence, err := client.Do(ctx, target)
	if err == nil || core.KindOf(err) != core.PartialAnalysis || !evidence.BodyTruncated || string(evidence.Body) != "123" || evidence.BodyHashComplete || !body.wasClosed() {
		t.Fatalf("body limit evidence=%+v err=%v closed=%v", evidence, err, body.wasClosed())
	}

	client, _, target, _, _ = httpTestClient(t, RequestLimits{MaxRequests: 2, MaxBodyBytes: 3, MaxTotalBodyBytes: 4})
	first := &trackingBody{reader: strings.NewReader("abc")}
	second := &trackingBody{reader: strings.NewReader("def")}
	transport = &fakeHTTPRoundTripper{responses: []*http.Response{
		newHTTPResponse(http.StatusFound, http.Header{"Location": []string{"http://challenge.test/next"}}, first),
		newHTTPResponse(http.StatusOK, nil, second),
	}}
	client.roundTripper = transport
	evidence, err = client.Do(ctx, target)
	if err == nil || core.KindOf(err) != core.PartialAnalysis || !evidence.BodyTruncated || string(evidence.Body) != "d" || !first.wasClosed() || !second.wasClosed() {
		t.Fatalf("aggregate limit evidence=%+v err=%v first=%v second=%v", evidence, err, first.wasClosed(), second.wasClosed())
	}

	client, _, target, _, _ = httpTestClient(t, RequestLimits{MaxRequests: 2, MaxBodyBytes: 3, MaxTotalBodyBytes: 3})
	first = &trackingBody{reader: strings.NewReader("abc")}
	second = &trackingBody{reader: strings.NewReader("never-requested")}
	transport = &fakeHTTPRoundTripper{responses: []*http.Response{
		newHTTPResponse(http.StatusFound, http.Header{"Location": []string{"http://challenge.test/next"}}, first),
		newHTTPResponse(http.StatusOK, nil, second),
	}}
	client.roundTripper = transport
	evidence, err = client.Do(ctx, target)
	if err == nil || core.KindOf(err) != core.PartialAnalysis || len(transport.requests) != 1 || !first.wasClosed() || second.wasClosed() {
		t.Fatalf("exact aggregate limit evidence=%+v err=%v requests=%d first=%v second=%v", evidence, err, len(transport.requests), first.wasClosed(), second.wasClosed())
	}
}

func TestHTTPCancellationDuringBodyRead(t *testing.T) {
	client, _, target, _, _ := httpTestClient(t, RequestLimits{})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	body := contextBody{ctx: ctx}
	client.roundTripper = &fakeHTTPRoundTripper{responses: []*http.Response{newHTTPResponse(200, nil, &body)}}
	done := make(chan struct{})
	started := make(chan struct{})
	var evidence ResponseEvidence
	var err error
	body.started = started
	go func() {
		defer close(done)
		evidence, err = client.Do(ctx, target)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("body read did not start")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Do() did not stop after cancellation")
	}
	if err == nil || core.KindOf(err) != core.Cancelled || evidence.BodyBytesCaptured != 0 {
		t.Fatalf("cancellation evidence=%+v err=%v", evidence, err)
	}
}

func TestHTTPCancellationAtResolverDialHeaderAndRedirectBoundaries(t *testing.T) {
	t.Run("resolver", func(t *testing.T) {
		client, _, target, _, _ := httpTestClient(t, RequestLimits{})
		started := make(chan struct{})
		client.resolver = &blockingResolver{started: started}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := client.Do(ctx, target); done <- err }()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("resolver did not start")
		}
		cancel()
		if err := <-done; err == nil || core.KindOf(err) != core.Cancelled {
			t.Fatalf("resolver cancellation error = %v", err)
		}
	})

	t.Run("dial", func(t *testing.T) {
		client, _, target, _, _ := httpTestClient(t, RequestLimits{})
		started := make(chan struct{})
		client.dialer = &blockingDialer{started: started}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := client.Do(ctx, target); done <- err }()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("dial did not start")
		}
		cancel()
		if err := <-done; err == nil || core.KindOf(err) != core.Cancelled {
			t.Fatalf("dial cancellation error = %v", err)
		}
	})

	t.Run("headers", func(t *testing.T) {
		client, _, target, _, _ := httpTestClient(t, RequestLimits{})
		started := make(chan struct{})
		client.roundTripper = &blockingRoundTripper{started: started}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := client.Do(ctx, target); done <- err }()
		select {
		case <-started:
		case <-time.After(time.Second):
			t.Fatal("header wait did not start")
		}
		cancel()
		if err := <-done; err == nil || core.KindOf(err) != core.Cancelled {
			t.Fatalf("header cancellation error = %v", err)
		}
	})

	t.Run("redirect", func(t *testing.T) {
		client, _, target, _, _ := httpTestClient(t, RequestLimits{MaxRequests: 2})
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		first := &cancelOnCloseBody{reader: strings.NewReader("redirect"), cancel: cancel}
		second := &trackingBody{reader: strings.NewReader("must-not-run")}
		transport := &fakeHTTPRoundTripper{responses: []*http.Response{
			newHTTPResponse(http.StatusFound, http.Header{"Location": []string{"http://challenge.test/next"}}, first),
			newHTTPResponse(http.StatusOK, nil, second),
		}}
		client.roundTripper = transport
		_, err := client.Do(ctx, target)
		if err == nil || core.KindOf(err) != core.Cancelled || len(transport.requests) != 1 || second.wasClosed() {
			t.Fatalf("redirect cancellation error=%v requests=%d second-closed=%v", err, len(transport.requests), second.wasClosed())
		}
	})
}

func TestHTTPMalformedResponsesAndCleanup(t *testing.T) {
	tests := []struct {
		name string
		make func(*trackingBody) *http.Response
		kind core.Kind
	}{
		{name: "invalid-status", make: func(body *trackingBody) *http.Response { return newHTTPResponse(0, nil, body) }, kind: core.Parser},
		{name: "malformed-location", make: func(body *trackingBody) *http.Response {
			return newHTTPResponse(http.StatusFound, http.Header{"Location": []string{"http://challenge.test/%zz"}}, body)
		}, kind: core.InvalidInput},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client, _, target, _, _ := httpTestClient(t, RequestLimits{})
			body := &trackingBody{reader: strings.NewReader("body")}
			client.roundTripper = &fakeHTTPRoundTripper{responses: []*http.Response{test.make(body)}}
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := client.Do(ctx, target); err == nil || core.KindOf(err) != test.kind || !body.wasClosed() {
				t.Fatalf("error=%v kind=%s closed=%v", err, core.KindOf(err), body.wasClosed())
			}
		})
	}

	t.Run("nil-response-body", func(t *testing.T) {
		client, _, target, _, _ := httpTestClient(t, RequestLimits{})
		client.roundTripper = &fakeHTTPRoundTripper{responses: []*http.Response{{StatusCode: http.StatusOK}}}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := client.Do(ctx, target); err == nil || core.KindOf(err) != core.ToolExecution {
			t.Fatalf("nil-body error=%v", err)
		}
	})

	t.Run("header-limit-closes", func(t *testing.T) {
		client, _, target, _, _ := httpTestClient(t, RequestLimits{MaxHeaderBytes: 4})
		body := &trackingBody{reader: strings.NewReader("body")}
		client.roundTripper = &fakeHTTPRoundTripper{responses: []*http.Response{newHTTPResponse(http.StatusOK, http.Header{"X-Large": []string{"123456"}}, body)}}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := client.Do(ctx, target); err == nil || core.KindOf(err) != core.PartialAnalysis || !body.wasClosed() {
			t.Fatalf("header-limit error=%v closed=%v", err, body.wasClosed())
		}
	})

	t.Run("response-and-error-closes", func(t *testing.T) {
		client, _, target, _, _ := httpTestClient(t, RequestLimits{})
		body := &trackingBody{reader: strings.NewReader("body")}
		client.roundTripper = &responseErrorRoundTripper{response: newHTTPResponse(http.StatusOK, nil, body), err: errors.New("response error")}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if _, err := client.Do(ctx, target); err == nil || core.KindOf(err) != core.ToolExecution || !body.wasClosed() {
			t.Fatalf("response-error=%v closed=%v", err, body.wasClosed())
		}
	})
}

func TestHTTPScopedTransportUsesNumericDialAndNativeBounds(t *testing.T) {
	client, _, target, resolver, dialer := httpTestClient(t, RequestLimits{MaxHeaderBytes: 4096})
	transport, ok := client.scopedTransport(&target).(*http.Transport)
	if !ok || transport.Proxy != nil || !transport.DisableKeepAlives || !transport.DisableCompression || transport.MaxResponseHeaderBytes != 4096 {
		t.Fatalf("transport = %#v", transport)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	connection, err := transport.DialContext(ctx, "tcp", "challenge.test:80")
	if err != nil {
		t.Fatalf("DialContext() error = %v", err)
	}
	_ = connection.Close()
	if len(resolver.calls) != 1 || len(dialer.addresses) != 1 || dialer.addresses[0] != "203.0.113.1:80" {
		t.Fatalf("resolver=%v dialer=%v", resolver.calls, dialer.addresses)
	}
}

func TestHTTPTransportFailureDoesNotRetry(t *testing.T) {
	client, _, target, _, _ := httpTestClient(t, RequestLimits{})
	transport := &fakeHTTPRoundTripper{err: errors.New("transport failure")}
	client.roundTripper = transport
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := client.Do(ctx, target); err == nil || core.KindOf(err) != core.ToolExecution {
		t.Fatalf("transport error = %v, want tool execution", err)
	}
	if len(transport.requests) != 1 {
		t.Fatalf("round trips = %d, want one", len(transport.requests))
	}
}
