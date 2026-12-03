package web

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/scope"
)

func testScope(t *testing.T) scope.NormalizedScope {
	t.Helper()
	value, err := scope.NormalizeScope(scope.ScopeSpec{
		Version: 1, Hostnames: []string{"challenge.test"}, Ports: []uint16{80},
		Schemes: []string{"http"}, Paths: []string{"/"}, AllowPrivate: true,
	})
	if err != nil {
		t.Fatalf("NormalizeScope: %v", err)
	}
	return value
}

func testContext() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), time.Second)
}

func TestInventoryValidation(t *testing.T) {
	allowed := testScope(t)
	ctx, cancel := testContext()
	defer cancel()
	if _, err := InventoryResponse(context.Background(), ResponseInput{SafeURL: "http://challenge.test/"}, allowed, InventoryLimits{}); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("missing context deadline should be invalid: %v", err)
	}
	if _, err := InventoryResponse(ctx, ResponseInput{SafeURL: "http://outside.test/"}, allowed, InventoryLimits{}); err == nil || core.KindOf(err) != core.ScopeViolation {
		t.Fatalf("out-of-scope URL should be rejected: %v", err)
	}
	bad := InventoryLimits{MaxTokens: maxInventoryTokens + 1}
	if _, err := InventoryResponse(ctx, ResponseInput{SafeURL: "http://challenge.test/"}, allowed, bad); err == nil || core.KindOf(err) != core.InvalidInput {
		t.Fatalf("over-ceiling limits should be rejected: %v", err)
	}
	_ = ctx
}

func TestInventoryHeadersAndCookies(t *testing.T) {
	allowed := testScope(t)
	ctx, cancel := testContext()
	defer cancel()
	result, err := InventoryResponse(ctx, ResponseInput{
		SourceRef: "HTTP-response:1", SafeURL: "http://challenge.test/", ContentType: "text/plain",
		Headers: map[string][]string{
			"Content-Security-Policy": {"default-src 'self'"},
			"X-Frame-Options":         {"DENY", "SAMEORIGIN"},
			"X-Secret":                {"do-not-copy"},
		},
		CookieLines: []string{"session=super-secret; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=10"},
	}, allowed, InventoryLimits{})
	if err != nil {
		t.Fatalf("InventoryResponse: %v", err)
	}
	if !result.Complete || len(result.Headers) != 2 || len(result.Cookies) != 1 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if result.Cookies[0].Name != "session" || !result.Cookies[0].ValuePresent || !result.Cookies[0].HTTPOnly || !result.Cookies[0].Secure || result.Cookies[0].SameSite != "Lax" || !result.Cookies[0].MaxAgePresent {
		t.Fatalf("cookie attributes not observed: %+v", result.Cookies[0])
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "super-secret") {
		t.Fatalf("cookie value leaked: %s", encoded)
	}
	if len(result.Headers[1].Values) != 2 || result.Headers[1].DuplicateCount != 2 {
		t.Fatalf("duplicate header metadata missing: %+v", result.Headers[1])
	}
}

func TestInventoryHTMLFieldsAndScope(t *testing.T) {
	allowed := testScope(t)
	ctx, cancel := testContext()
	defer cancel()
	body := []byte(`<!-- inspect-me -->
<a href="/docs?token=secret#fragment">docs</a>
<a href="http://outside.test/pwn">outside</a>
<link rel="stylesheet" href="/style.css">
<form method="post" action="/submit?next=secret" enctype="application/x-www-form-urlencoded">
 <input type="text" name="username" value="secret"><textarea name="comment"></textarea>
 <button name="go" onclick="javascript:alert(1)">Go</button>
</form>
<script src="/app.js?v=secret" defer></script><script>window.secret = 1;</script>`)
	result, err := InventoryResponse(ctx, ResponseInput{SourceRef: "HTTP-response:2", SafeURL: "http://challenge.test/index", ContentType: "text/html", Body: body}, allowed, InventoryLimits{})
	if err != nil {
		t.Fatalf("InventoryResponse: %v", err)
	}
	if !result.Complete || len(result.Comments) != 1 || len(result.Links) != 3 || len(result.Forms) != 1 {
		t.Fatalf("unexpected HTML result: %+v", result)
	}
	if result.Links[0].URL != "http://challenge.test:80/docs" || result.Links[0].QueryKeys[0] != "token" || result.Links[0].ScopeClass != "same_scope" {
		t.Fatalf("link sanitization failed: %+v", result.Links[0])
	}
	if result.Links[1].ScopeClass != "out_of_scope" || strings.Contains(result.Links[1].URL, "pwn") == false {
		t.Fatalf("out-of-scope observation missing: %+v", result.Links[1])
	}
	if len(result.Forms[0].Controls) != 3 || result.Forms[0].Method != "POST" || result.Forms[0].Action != "http://challenge.test:80/submit" {
		t.Fatalf("form inventory failed: %+v", result.Forms[0])
	}
	if len(result.Parameters) < 4 {
		t.Fatalf("parameter inventory too small: %+v", result.Parameters)
	}
	if len(result.Scripts) < 3 {
		t.Fatalf("script/event inventory too small: %+v", result.Scripts)
	}
	for _, script := range result.Scripts {
		if strings.Contains(script.Source, "secret") {
			t.Fatalf("script query value leaked: %+v", script)
		}
	}
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), "inspect-me") || strings.Contains(string(encoded), "secret") {
		t.Fatalf("raw comment/body content escaped serialized inventory: %s", encoded)
	}
}

func TestInventoryMalformedAndPartial(t *testing.T) {
	allowed := testScope(t)
	ctx, cancel := testContext()
	defer cancel()
	result, err := InventoryResponse(ctx, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: []byte("<!-- never closes")}, allowed, InventoryLimits{})
	if err == nil || core.KindOf(err) != core.PartialAnalysis || result.Complete || result.PartialReason == "" {
		t.Fatalf("malformed comment should be partial: result=%+v err=%v", result, err)
	}
	result, err = InventoryResponse(ctx, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/plain", CookieLines: []string{"bad-cookie"}}, allowed, InventoryLimits{})
	if err == nil || core.KindOf(err) != core.PartialAnalysis || len(result.Cookies) != 1 || !result.Cookies[0].Malformed {
		t.Fatalf("malformed cookie should be partial and marked: result=%+v err=%v", result, err)
	}
	result, err = InventoryResponse(ctx, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: []byte(`<a href="javascript:alert(1)"><input name="x" x="1" x="2">`)}, allowed, InventoryLimits{})
	if err == nil || core.KindOf(err) != core.PartialAnalysis || len(result.Links) != 1 || result.Links[0].ScopeClass != "unsupported" {
		t.Fatalf("unsafe/malformed HTML result=%+v err=%v", result, err)
	}
	result, err = InventoryResponse(ctx, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: []byte("<a href='/'/>"), BodyTruncated: true}, allowed, InventoryLimits{})
	if err == nil || core.KindOf(err) != core.PartialAnalysis || result.Complete {
		t.Fatalf("transport truncation should be partial: result=%+v err=%v", result, err)
	}
}

func TestInventoryCancellationAndLimits(t *testing.T) {
	allowed := testScope(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	cancel()
	deadlineCtx, deadlineCancel := context.WithTimeout(context.Background(), time.Second)
	defer deadlineCancel()
	if _, err := InventoryResponse(deadlineCtx, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: []byte("<a href='/'>x</a>")}, allowed, InventoryLimits{}); err != nil {
		t.Fatalf("baseline inventory: %v", err)
	}
	// A canceled context is rejected at the first scan boundary, before any later token.
	if _, err := InventoryResponse(ctx, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: []byte("<a href='/'>x</a>")}, allowed, InventoryLimits{}); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("cancellation was not propagated: %v", err)
	}
	result, err := InventoryResponse(deadlineCtx, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: []byte("<a href='/1'></a><a href='/2'></a>")}, allowed, InventoryLimits{MaxLinks: 1})
	if err == nil || core.KindOf(err) != core.PartialAnalysis || result.PartialReason == "" {
		t.Fatalf("link limit should be partial: result=%+v err=%v", result, err)
	}
	if errors.Is(err, context.Canceled) {
		t.Fatalf("limit error incorrectly reported as cancellation")
	}
	midScan := &cancelAfterContext{Context: deadlineCtx, cancelAfter: 4}
	if _, err := InventoryResponse(midScan, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: []byte("<a href='/1'></a><a href='/2'></a><a href='/3'></a>")}, allowed, InventoryLimits{}); err == nil || core.KindOf(err) != core.Cancelled {
		t.Fatalf("mid-scan cancellation was not propagated: %v", err)
	}
}

func TestInventoryDeterminism(t *testing.T) {
	allowed := testScope(t)
	body := []byte(`<a href="/b?z=1&a=2"></a><a href="/a"></a><a href="/a"></a><script>abc</script>`)
	ctx1, cancel1 := testContext()
	defer cancel1()
	first, err := InventoryResponse(ctx1, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: body}, allowed, InventoryLimits{})
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := testContext()
	defer cancel2()
	second, err := InventoryResponse(ctx2, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: body}, allowed, InventoryLimits{})
	if err != nil {
		t.Fatal(err)
	}
	left, _ := json.Marshal(first)
	right, _ := json.Marshal(second)
	if len(first.Links) != 2 {
		t.Fatalf("duplicate link was not merged: %+v", first.Links)
	}
	if string(left) != string(right) {
		t.Fatalf("inventory is not deterministic:\n%s\n%s", left, right)
	}
}

func TestInventoryCorrectiveCoverage(t *testing.T) {
	allowed := testScope(t)
	partial := func(t *testing.T, limits InventoryLimits, input ResponseInput) {
		t.Helper()
		ctx, cancel := testContext()
		defer cancel()
		result, err := InventoryResponse(ctx, input, allowed, limits)
		if err == nil || core.KindOf(err) != core.PartialAnalysis || result.Complete {
			t.Fatalf("expected bounded partial result: result=%+v err=%v", result, err)
		}
	}
	base := func(body string) ResponseInput {
		return ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/html", Body: []byte(body)}
	}
	partial(t, InventoryLimits{MaxInputBytes: 4}, base("<a href='/x'>x</a>"))
	partial(t, InventoryLimits{MaxTokens: 1}, base("<a href='/1'></a><a href='/2'></a>"))
	partial(t, InventoryLimits{MaxHeaders: 1}, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/plain", Headers: map[string][]string{"X-Frame-Options": {"DENY"}, "Content-Type": {"text/plain"}}})
	partial(t, InventoryLimits{MaxCookies: 1}, ResponseInput{SafeURL: "http://challenge.test/", ContentType: "text/plain", CookieLines: []string{"a=1", "b=2"}})
	partial(t, InventoryLimits{MaxComments: 1}, base("<!-- one --><!-- two -->"))
	partial(t, InventoryLimits{MaxLinks: 1}, base("<a href='/1'></a><a href='/2'></a>"))
	partial(t, InventoryLimits{MaxForms: 1}, base("<form></form><form></form>"))
	partial(t, InventoryLimits{MaxControlsPerForm: 1}, base("<form><input name='a'><input name='b'></form>"))
	partial(t, InventoryLimits{MaxParameters: 1}, base("<form><input name='a'><input name='b'></form>"))
	partial(t, InventoryLimits{MaxScripts: 1}, base("<script>a</script><script>b</script>"))
	partial(t, InventoryLimits{MaxAttributeBytes: 8}, base("<a href='/long'>x</a>"))
	partial(t, InventoryLimits{MaxWarnings: 1}, base("<a x='unterminated"))

	ctx, cancel := testContext()
	defer cancel()
	result, err := InventoryResponse(ctx, base("<form><input name='abcdef'></form>"), allowed, InventoryLimits{MaxObservationBytes: 4})
	if err != nil || len(result.Forms) != 1 || len(result.Forms[0].Controls) != 1 || len(result.Forms[0].Controls[0].Name) > 4 {
		t.Fatalf("observation bound failed: result=%+v err=%v", result, err)
	}
	invalid := base("<a href='/'>&\xff</a>")
	result, err = InventoryResponse(ctx, invalid, allowed, InventoryLimits{})
	if err == nil || core.KindOf(err) != core.PartialAnalysis || result.Complete || utf8.Valid(invalid.Body) {
		t.Fatalf("invalid UTF-8 was not partial: result=%+v err=%v", result, err)
	}
	longMeta := ResponseInput{SourceRef: strings.Repeat("r", maxInventorySourceRefBytes+1), SafeURL: "http://challenge.test/", ContentType: strings.Repeat("t", maxInventoryContentTypeBytes+1)}
	result, err = InventoryResponse(ctx, longMeta, allowed, InventoryLimits{})
	if err == nil || core.KindOf(err) != core.PartialAnalysis || result.Complete || len(result.SourceRef) > maxInventorySourceRefBytes {
		t.Fatalf("metadata bounds were not enforced: result=%+v err=%v", result, err)
	}
}

func TestInventoryIngressBoundsBeforeNormalization(t *testing.T) {
	allowed := testScope(t)
	ctx, cancel := testContext()
	defer cancel()
	huge := strings.Repeat("x", int(DefaultInventoryLimits().MaxObservationBytes)+1)
	result, err := InventoryResponse(ctx, ResponseInput{
		SafeURL:     "http://challenge.test/",
		ContentType: "text/plain",
		Headers:     map[string][]string{"X-Frame-Options": {huge}},
		CookieLines: []string{"session=" + huge},
	}, allowed, InventoryLimits{})
	if err == nil || core.KindOf(err) != core.PartialAnalysis || result.Complete {
		t.Fatalf("oversized header/cookie input should be partial: result=%+v err=%v", result, err)
	}
	if len(result.Headers) != 1 || len(result.Headers[0].Values) != 1 || len(result.Headers[0].Values[0]) > int(DefaultInventoryLimits().MaxObservationBytes) {
		t.Fatalf("header value was not bounded at ingress: %+v", result.Headers)
	}
	if len(result.Cookies) != 1 {
		t.Fatalf("cookie observation missing: %+v", result.Cookies)
	}
}

type cancelAfterContext struct {
	context.Context
	calls       int
	cancelAfter int
}

func (ctx *cancelAfterContext) Err() error {
	ctx.calls++
	if ctx.calls >= ctx.cancelAfter {
		return context.Canceled
	}
	return ctx.Context.Err()
}
