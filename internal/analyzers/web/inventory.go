// Package web contains bounded, side-effect-free web response analysis.
package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/scope"
)

const (
	defaultInventoryInputBytes       int64 = 1 << 20
	maxInventoryInputBytes           int64 = 32 << 20
	defaultInventoryTokens                 = 10000
	maxInventoryTokens                     = 100000
	defaultInventoryHeaders                = 32
	maxInventoryHeaders                    = 256
	defaultInventoryCookies                = 64
	maxInventoryCookies                    = 512
	defaultInventoryComments               = 128
	maxInventoryComments                   = 1024
	defaultInventoryLinks                  = 256
	maxInventoryLinks                      = 4096
	defaultInventoryForms                  = 64
	maxInventoryForms                      = 512
	defaultInventoryControls               = 64
	maxInventoryControls                   = 512
	defaultInventoryParameters             = 512
	maxInventoryParameters                 = 8192
	defaultInventoryScripts                = 128
	maxInventoryScripts                    = 1024
	defaultInventoryAttributeBytes   int64 = 4096
	maxInventoryAttributeBytes       int64 = 1 << 20
	defaultInventoryObservationBytes int64 = 8192
	maxInventoryObservationBytes     int64 = 1 << 20
	defaultInventoryWarnings               = 64
	maxInventoryWarnings                   = 512
	defaultInventoryDeadline               = 5 * time.Second
	maxInventoryDeadline                   = 2 * time.Minute
	maxInventorySourceRefBytes             = 256
	maxInventoryContentTypeBytes           = 256
	maxInventoryHeaderKeys                 = 256
	maxInventoryHeaderValues               = 16
)

// InventoryLimits bounds CPU, memory, and result cardinality for one response.
// Zero values select the documented defaults; values above hard ceilings fail.
type InventoryLimits struct {
	MaxInputBytes       int64
	MaxTokens           int
	MaxHeaders          int
	MaxCookies          int
	MaxComments         int
	MaxLinks            int
	MaxForms            int
	MaxControlsPerForm  int
	MaxParameters       int
	MaxScripts          int
	MaxAttributeBytes   int64
	MaxObservationBytes int64
	MaxWarnings         int
	Deadline            time.Duration
}

// DefaultInventoryLimits returns conservative limits for one response.
func DefaultInventoryLimits() InventoryLimits {
	return InventoryLimits{
		MaxInputBytes: defaultInventoryInputBytes, MaxTokens: defaultInventoryTokens,
		MaxHeaders: defaultInventoryHeaders, MaxCookies: defaultInventoryCookies,
		MaxComments: defaultInventoryComments, MaxLinks: defaultInventoryLinks,
		MaxForms: defaultInventoryForms, MaxControlsPerForm: defaultInventoryControls,
		MaxParameters: defaultInventoryParameters, MaxScripts: defaultInventoryScripts,
		MaxAttributeBytes: defaultInventoryAttributeBytes, MaxObservationBytes: defaultInventoryObservationBytes,
		MaxWarnings: defaultInventoryWarnings,
		Deadline:    defaultInventoryDeadline,
	}
}

func (limits InventoryLimits) normalized() (InventoryLimits, error) {
	defaults := DefaultInventoryLimits()
	if limits.MaxInputBytes == 0 {
		limits.MaxInputBytes = defaults.MaxInputBytes
	}
	if limits.MaxTokens == 0 {
		limits.MaxTokens = defaults.MaxTokens
	}
	if limits.MaxHeaders == 0 {
		limits.MaxHeaders = defaults.MaxHeaders
	}
	if limits.MaxCookies == 0 {
		limits.MaxCookies = defaults.MaxCookies
	}
	if limits.MaxComments == 0 {
		limits.MaxComments = defaults.MaxComments
	}
	if limits.MaxLinks == 0 {
		limits.MaxLinks = defaults.MaxLinks
	}
	if limits.MaxForms == 0 {
		limits.MaxForms = defaults.MaxForms
	}
	if limits.MaxControlsPerForm == 0 {
		limits.MaxControlsPerForm = defaults.MaxControlsPerForm
	}
	if limits.MaxParameters == 0 {
		limits.MaxParameters = defaults.MaxParameters
	}
	if limits.MaxScripts == 0 {
		limits.MaxScripts = defaults.MaxScripts
	}
	if limits.MaxAttributeBytes == 0 {
		limits.MaxAttributeBytes = defaults.MaxAttributeBytes
	}
	if limits.MaxObservationBytes == 0 {
		limits.MaxObservationBytes = defaults.MaxObservationBytes
	}
	if limits.MaxWarnings == 0 {
		limits.MaxWarnings = defaults.MaxWarnings
	}
	if limits.Deadline == 0 {
		limits.Deadline = defaults.Deadline
	}
	if limits.MaxInputBytes < 1 || limits.MaxInputBytes > maxInventoryInputBytes ||
		limits.MaxTokens < 1 || limits.MaxTokens > maxInventoryTokens ||
		limits.MaxHeaders < 1 || limits.MaxHeaders > maxInventoryHeaders ||
		limits.MaxCookies < 1 || limits.MaxCookies > maxInventoryCookies ||
		limits.MaxComments < 1 || limits.MaxComments > maxInventoryComments ||
		limits.MaxLinks < 1 || limits.MaxLinks > maxInventoryLinks ||
		limits.MaxForms < 1 || limits.MaxForms > maxInventoryForms ||
		limits.MaxControlsPerForm < 1 || limits.MaxControlsPerForm > maxInventoryControls ||
		limits.MaxParameters < 1 || limits.MaxParameters > maxInventoryParameters ||
		limits.MaxScripts < 1 || limits.MaxScripts > maxInventoryScripts ||
		limits.MaxAttributeBytes < 1 || limits.MaxAttributeBytes > maxInventoryAttributeBytes ||
		limits.MaxObservationBytes < 1 || limits.MaxObservationBytes > maxInventoryObservationBytes ||
		limits.MaxWarnings < 1 || limits.MaxWarnings > maxInventoryWarnings ||
		limits.Deadline <= 0 || limits.Deadline > maxInventoryDeadline {
		return InventoryLimits{}, core.NewError(core.InvalidInput, "web.inventory.limits", "inventory limits are outside the safety ceiling", nil, false)
	}
	return limits, nil
}

// ResponseInput is the bounded response envelope supplied by the accepted
// native transport. CookieLines are transient adapter input and are never
// copied into a result.
type ResponseInput struct {
	SourceRef     string
	SafeURL       string
	StatusCode    int
	ContentType   string
	Body          []byte
	BodyTruncated bool
	Headers       map[string][]string
	CookieLines   []string
}

type HeaderObservation struct {
	Name           string   `json:"name"`
	Values         []string `json:"values,omitempty"`
	Present        bool     `json:"present"`
	DuplicateCount int      `json:"duplicate_count,omitempty"`
}

type CookieObservation struct {
	Name           string `json:"name"`
	ValuePresent   bool   `json:"value_present"`
	Domain         string `json:"domain,omitempty"`
	Path           string `json:"path,omitempty"`
	SameSite       string `json:"same_site,omitempty"`
	MaxAgePresent  bool   `json:"max_age_present,omitempty"`
	ExpiresPresent bool   `json:"expires_present,omitempty"`
	Secure         bool   `json:"secure,omitempty"`
	HTTPOnly       bool   `json:"http_only,omitempty"`
	Partitioned    bool   `json:"partitioned,omitempty"`
	Malformed      bool   `json:"malformed,omitempty"`
}

type CommentObservation struct {
	Offset int    `json:"offset"`
	Length int    `json:"length"`
	SHA256 string `json:"sha256"`
}

type LinkObservation struct {
	Tag        string   `json:"tag"`
	Attribute  string   `json:"attribute"`
	URL        string   `json:"url,omitempty"`
	QueryKeys  []string `json:"query_keys,omitempty"`
	ScopeClass string   `json:"scope_class"`
	Offset     int      `json:"offset"`
}

type ControlObservation struct {
	Tag          string `json:"tag"`
	Type         string `json:"type,omitempty"`
	Name         string `json:"name,omitempty"`
	ValuePresent bool   `json:"value_present,omitempty"`
	Offset       int    `json:"offset"`
}

type FormObservation struct {
	Method     string               `json:"method"`
	Action     string               `json:"action,omitempty"`
	QueryKeys  []string             `json:"query_keys,omitempty"`
	ScopeClass string               `json:"scope_class"`
	Enctype    string               `json:"enctype,omitempty"`
	Controls   []ControlObservation `json:"controls,omitempty"`
	Offset     int                  `json:"offset"`
}

type ParameterObservation struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	Offset int    `json:"offset"`
}

type ScriptObservation struct {
	Source       string `json:"source,omitempty"`
	ScopeClass   string `json:"scope_class,omitempty"`
	Type         string `json:"type,omitempty"`
	Inline       bool   `json:"inline,omitempty"`
	EventHandler bool   `json:"event_handler,omitempty"`
	ByteLength   int    `json:"byte_length,omitempty"`
	SHA256       string `json:"sha256,omitempty"`
	Async        bool   `json:"async,omitempty"`
	Defer        bool   `json:"defer,omitempty"`
	Offset       int    `json:"offset"`
}

// Inventory is a bounded transient result. Raw response bytes and comment
// previews are never stored in it; only explicitly bounded safe metadata and
// hashes are returned.
type Inventory struct {
	SourceRef     string                 `json:"source_ref,omitempty"`
	Complete      bool                   `json:"complete"`
	PartialReason string                 `json:"partial_reason,omitempty"`
	Headers       []HeaderObservation    `json:"headers,omitempty"`
	Cookies       []CookieObservation    `json:"cookies,omitempty"`
	Comments      []CommentObservation   `json:"comments,omitempty"`
	Links         []LinkObservation      `json:"links,omitempty"`
	Forms         []FormObservation      `json:"forms,omitempty"`
	Parameters    []ParameterObservation `json:"parameters,omitempty"`
	Scripts       []ScriptObservation    `json:"scripts,omitempty"`
	Warnings      []string               `json:"warnings,omitempty"`
}

// InventoryResponse performs bounded, side-effect-free web inventory.
func InventoryResponse(ctx context.Context, input ResponseInput, allowed scope.NormalizedScope, limits InventoryLimits) (Inventory, error) {
	result := Inventory{SourceRef: boundedText(input.SourceRef, maxInventorySourceRefBytes)}
	if ctx == nil {
		return result, invalidInventory("context is required", nil)
	}
	if _, ok := ctx.Deadline(); !ok {
		return result, invalidInventory("context deadline is required", nil)
	}
	if len(input.SourceRef) > maxInventorySourceRefBytes {
		result.PartialReason = "source reference byte limit reached"
	}
	limits, err := limits.normalized()
	if err != nil {
		return result, err
	}
	if strings.TrimSpace(input.SafeURL) == "" {
		return result, invalidInventory("safe response URL is required", nil)
	}
	base, matched, err := scope.MatchURL(allowed, input.SafeURL)
	if err != nil {
		return result, invalidInventory("safe response URL is invalid", err)
	}
	if !matched {
		return result, core.NewError(core.ScopeViolation, "web.inventory", "response URL is outside scope", nil, false)
	}
	if int64(len(input.Body)) > limits.MaxInputBytes {
		input.Body = input.Body[:int(limits.MaxInputBytes)]
		result.PartialReason = "input byte limit reached"
		result.Complete = false
	}
	if input.BodyTruncated && result.PartialReason == "" {
		result.PartialReason = "transport body was truncated"
	}
	if !utf8.Valid(input.Body) && result.PartialReason == "" {
		result.PartialReason = "invalid UTF-8 in response body"
	}
	if err := checkInventoryContext(ctx); err != nil {
		return result, err
	}
	addHeaderObservations(&result, input.Headers, limits)
	parseCookies(&result, input.CookieLines, limits)
	contentType := boundedText(input.ContentType, maxInventoryContentTypeBytes)
	if len(input.ContentType) > len(contentType) && result.PartialReason == "" {
		result.PartialReason = "content type byte limit reached"
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	if mediaType != "" && mediaType != "text/html" && mediaType != "application/xhtml+xml" {
		if result.PartialReason == "" {
			result.Complete = true
		}
		return result, partialIfNeeded(result)
	}
	if mediaType == "" && len(input.Body) == 0 {
		if result.PartialReason == "" {
			result.Complete = true
		}
		return result, partialIfNeeded(result)
	}

	scanner := inventoryScanner{ctx: ctx, allowed: allowed, base: base, limits: limits, result: &result}
	scanner.scan(input.Body)
	if input.BodyTruncated && result.PartialReason == "" {
		result.PartialReason = "transport body was truncated"
	}
	if result.PartialReason == "" {
		result.Complete = true
	}
	if err := scanner.err; err != nil {
		return result, err
	}
	return result, partialIfNeeded(result)
}

type inventoryScanner struct {
	ctx     context.Context
	allowed scope.NormalizedScope
	base    scope.NormalizedURL
	limits  InventoryLimits
	result  *Inventory
	err     error
	tokens  int
	forms   []int
}

func (s *inventoryScanner) scan(body []byte) {
	for pos := 0; pos < len(body); {
		if err := s.tick(); err != nil {
			s.err = err
			return
		}
		if body[pos] != '<' {
			next := strings.IndexByte(string(body[pos:]), '<')
			if next < 0 {
				return
			}
			pos += next
			continue
		}
		if bytesHasPrefixFold(body[pos:], []byte("<!--")) {
			end := indexFold(body[pos+4:], []byte("-->"))
			if end < 0 {
				s.addWarning("unterminated HTML comment")
				s.addComment(pos+4, len(body)-(pos+4), body[pos+4:])
				s.result.PartialReason = "malformed HTML comment"
				return
			}
			s.addComment(pos+4, end, body[pos+4:pos+4+end])
			pos += 4 + end + 3
			continue
		}
		end, ok := tagEnd(body, pos+1)
		if !ok {
			s.addWarning("unterminated HTML tag")
			s.result.PartialReason = "malformed HTML tag"
			return
		}
		if int64(end-(pos+1)) > s.limits.MaxAttributeBytes {
			s.limit("HTML attribute byte limit reached")
			pos = end + 1
			continue
		}
		name, attrs, closing, malformed := parseTag(body[pos+1 : end])
		if malformed {
			s.addWarning("malformed HTML attributes")
			s.result.PartialReason = "malformed HTML attributes"
		}
		if name == "" {
			pos = end + 1
			continue
		}
		if closing {
			if name == "form" && len(s.forms) > 0 {
				s.forms = s.forms[:len(s.forms)-1]
			}
			pos = end + 1
			continue
		}
		s.processTag(name, attrs, pos)
		pos = end + 1
		if name == "script" {
			closeAt := indexFold(body[pos:], []byte("</script"))
			if closeAt < 0 {
				s.addScript(attrs, body[pos:], pos, true)
				s.addWarning("unterminated script element")
				s.result.PartialReason = "malformed script element"
				return
			}
			s.addScript(attrs, body[pos:pos+closeAt], pos, true)
			closeEnd, closeOK := tagEnd(body, pos+closeAt+2)
			if !closeOK {
				s.addWarning("unterminated script closing tag")
				s.result.PartialReason = "malformed script element"
				return
			}
			pos = closeEnd + 1
		}
	}
}

func (s *inventoryScanner) processTag(name string, attrs map[string]string, offset int) {
	if s.overCollection() {
		return
	}
	if name == "form" {
		if len(s.result.Forms) >= s.limits.MaxForms {
			s.limit("form limit reached")
			return
		}
		form := FormObservation{Method: normalizeMethod(attrs["method"]), Enctype: boundedText(attrs["enctype"], s.limits.MaxObservationBytes), Offset: offset}
		form.Action, form.QueryKeys, form.ScopeClass = s.reference(attrs["action"])
		s.result.Forms = append(s.result.Forms, form)
		s.forms = append(s.forms, len(s.result.Forms)-1)
		s.addParameters(form.QueryKeys, "form-action", offset)
	}
	if len(s.forms) > 0 && isControl(name) {
		idx := s.forms[len(s.forms)-1]
		form := &s.result.Forms[idx]
		if len(form.Controls) >= s.limits.MaxControlsPerForm {
			s.limit("control limit reached")
			return
		}
		control := ControlObservation{Tag: name, Type: boundedText(attrs["type"], s.limits.MaxObservationBytes), Name: boundedText(attrs["name"], s.limits.MaxObservationBytes), ValuePresent: attrs["value"] != "", Offset: offset}
		form.Controls = append(form.Controls, control)
		if control.Name != "" {
			s.addParameter(control.Name, "form-control", offset)
		}
	}
	for _, pair := range []struct{ tag, attr string }{{"a", "href"}, {"area", "href"}, {"link", "href"}, {"img", "src"}, {"iframe", "src"}} {
		if name == pair.tag {
			raw := attrs[pair.attr]
			if raw != "" {
				value, keys, class := s.reference(raw)
				s.addLink(LinkObservation{Tag: name, Attribute: pair.attr, URL: value, QueryKeys: keys, ScopeClass: class, Offset: offset})
				s.addParameters(keys, "link", offset)
			}
			break
		}
	}
	if name == "script" {
		if attrs["src"] == "" {
			s.addScript(attrs, nil, offset, false)
		}
	}
	for attr, value := range attrs {
		if strings.HasPrefix(attr, "on") {
			s.addScript(Smap("value", value), nil, offset, false)
		}
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "javascript:") {
			s.addScript(Smap("value", value), nil, offset, false)
		}
	}
}

func (s *inventoryScanner) addScript(attrs map[string]string, body []byte, offset int, inlineBody bool) {
	if len(s.result.Scripts) >= s.limits.MaxScripts {
		s.limit("script limit reached")
		return
	}
	if source := attrs["src"]; source != "" {
		value, _, class := s.reference(source)
		s.result.Scripts = append(s.result.Scripts, ScriptObservation{Source: value, ScopeClass: class, Type: boundedText(attrs["type"], s.limits.MaxObservationBytes), Async: hasAttr(attrs, "async"), Defer: hasAttr(attrs, "defer"), Offset: offset})
		return
	}
	if !inlineBody && attrs["value"] != "" {
		data := []byte(attrs["value"])
		sum := sha256.Sum256(data)
		s.result.Scripts = append(s.result.Scripts, ScriptObservation{Inline: true, EventHandler: true, ByteLength: len(data), SHA256: hex.EncodeToString(sum[:]), Offset: offset})
		return
	}
	if inlineBody {
		sum := sha256.Sum256(body)
		s.result.Scripts = append(s.result.Scripts, ScriptObservation{Inline: true, ByteLength: len(body), SHA256: hex.EncodeToString(sum[:]), Type: boundedText(attrs["type"], s.limits.MaxObservationBytes), Offset: offset})
	}
}

func (s *inventoryScanner) addComment(offset, length int, body []byte) {
	if len(s.result.Comments) >= s.limits.MaxComments {
		s.limit("comment limit reached")
		return
	}
	sum := sha256.Sum256(body)
	s.result.Comments = append(s.result.Comments, CommentObservation{Offset: offset, Length: length, SHA256: hex.EncodeToString(sum[:])})
}

func (s *inventoryScanner) addLink(link LinkObservation) {
	if len(s.result.Links) >= s.limits.MaxLinks {
		s.limit("link limit reached")
		return
	}
	for _, existing := range s.result.Links {
		if existing.Tag == link.Tag && existing.Attribute == link.Attribute && existing.URL == link.URL && existing.ScopeClass == link.ScopeClass {
			return
		}
	}
	s.result.Links = append(s.result.Links, link)
}

func (s *inventoryScanner) addParameter(name, source string, offset int) {
	name = boundedText(name, s.limits.MaxObservationBytes)
	if name == "" || len(s.result.Parameters) >= s.limits.MaxParameters {
		if name != "" {
			s.limit("parameter limit reached")
		}
		return
	}
	for _, existing := range s.result.Parameters {
		if existing.Name == name && existing.Source == source {
			return
		}
	}
	s.result.Parameters = append(s.result.Parameters, ParameterObservation{Name: name, Source: source, Offset: offset})
}

func (s *inventoryScanner) addParameters(keys []string, source string, offset int) {
	for _, key := range keys {
		s.addParameter(key, source, offset)
	}
}

func (s *inventoryScanner) reference(raw string) (string, []string, string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil, "absent"
	}
	if containsControl(raw) {
		return "", nil, "unsafe"
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", nil, "malformed"
	}
	if parsed.User != nil {
		return "", nil, "unsafe"
	}
	if parsed.Scheme != "" && parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", nil, "unsupported"
	}
	baseRaw := canonicalURL(s.base)
	baseParsed, err := url.Parse(baseRaw)
	if err != nil {
		return "", nil, "malformed"
	}
	resolved := baseParsed.ResolveReference(parsed)
	keys := queryKeys(resolved)
	resolved.RawQuery, resolved.Fragment, resolved.User = "", "", nil
	target, matched, err := scope.MatchURL(s.allowed, resolved.String())
	if err != nil {
		return "", keys, "malformed"
	}
	if !matched {
		return canonicalURL(target), keys, "out_of_scope"
	}
	return canonicalURL(target), keys, "same_scope"
}

func (s *inventoryScanner) tick() error {
	if err := checkInventoryContext(s.ctx); err != nil {
		return err
	}
	s.tokens++
	if s.tokens > s.limits.MaxTokens {
		s.limit("token limit reached")
		return core.NewError(core.PartialAnalysis, "web.inventory", "token limit reached", nil, false)
	}
	return nil
}

func (s *inventoryScanner) overCollection() bool { return s.tokens >= s.limits.MaxTokens }
func (s *inventoryScanner) limit(message string) {
	s.result.PartialReason = message
	s.addWarning(message)
}
func (s *inventoryScanner) addWarning(message string) {
	if len(s.result.Warnings) < s.limits.MaxWarnings {
		s.result.Warnings = append(s.result.Warnings, boundedText(message, s.limits.MaxObservationBytes))
	}
}

func addHeaderObservations(result *Inventory, headers map[string][]string, limits InventoryLimits) {
	allow := map[string]bool{"content-security-policy": true, "strict-transport-security": true, "x-content-type-options": true, "x-frame-options": true, "referrer-policy": true, "permissions-policy": true, "content-type": true, "content-length": true}
	observedHeaders := make(map[string][]string, len(allow))
	for key, values := range headers {
		if len(key) > maxInventoryHeaderKeys {
			result.PartialReason = "header key byte limit reached"
			continue
		}
		lower := strings.ToLower(strings.TrimSpace(key))
		if len(lower) == 0 || !allow[lower] {
			continue
		}
		if len(observedHeaders[lower]) >= maxInventoryHeaderValues {
			result.PartialReason = "header value limit reached"
			continue
		}
		remaining := maxInventoryHeaderValues - len(observedHeaders[lower])
		if len(values) < remaining {
			remaining = len(values)
		}
		observedHeaders[lower] = append(observedHeaders[lower], values[:remaining]...)
	}
	keys := make([]string, 0, len(observedHeaders))
	for key := range observedHeaders {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if len(result.Headers) >= limits.MaxHeaders {
			result.PartialReason = "header observation limit reached"
			break
		}
		if !allow[key] {
			continue
		}
		values := observedHeaders[key]
		observed := make([]string, 0, len(values))
		for _, value := range values {
			if int64(len(value)) > limits.MaxObservationBytes {
				result.PartialReason = "header value byte limit reached"
			}
			observed = append(observed, sanitizeHeaderValue(value, limits.MaxObservationBytes))
		}
		result.Headers = append(result.Headers, HeaderObservation{Name: canonicalHeaderName(key), Values: observed, Present: true, DuplicateCount: len(values)})
	}
}

func parseCookies(result *Inventory, lines []string, limits InventoryLimits) {
	for _, line := range lines {
		if len(result.Cookies) >= limits.MaxCookies {
			result.PartialReason = "cookie observation limit reached"
			break
		}
		originalLength := len(line)
		line = boundedText(line, limits.MaxObservationBytes)
		if originalLength > len(line) {
			result.PartialReason = "cookie observation byte limit reached"
		}
		parts := strings.Split(line, ";")
		first := strings.TrimSpace(parts[0])
		eq := strings.IndexByte(first, '=')
		cookie := CookieObservation{}
		if eq <= 0 {
			cookie.Malformed = true
			result.PartialReason = "malformed cookie line"
			result.Cookies = append(result.Cookies, cookie)
			continue
		}
		cookie.Name = boundedText(strings.TrimSpace(first[:eq]), limits.MaxObservationBytes)
		cookie.ValuePresent = strings.TrimSpace(first[eq+1:]) != ""
		if cookie.Name == "" || containsControl(cookie.Name) {
			cookie.Malformed = true
		}
		for _, raw := range parts[1:] {
			attr := strings.TrimSpace(raw)
			if attr == "" {
				continue
			}
			kv := strings.SplitN(attr, "=", 2)
			name := strings.ToLower(strings.TrimSpace(kv[0]))
			value := ""
			if len(kv) == 2 {
				value = strings.TrimSpace(kv[1])
			}
			switch name {
			case "domain":
				cookie.Domain = boundedText(value, limits.MaxObservationBytes)
			case "path":
				cookie.Path = boundedText(value, limits.MaxObservationBytes)
			case "samesite":
				cookie.SameSite = boundedText(value, limits.MaxObservationBytes)
			case "max-age":
				cookie.MaxAgePresent = true
			case "expires":
				cookie.ExpiresPresent = true
			case "secure":
				cookie.Secure = true
			case "httponly":
				cookie.HTTPOnly = true
			case "partitioned":
				cookie.Partitioned = true
			}
		}
		result.Cookies = append(result.Cookies, cookie)
	}
}

func partialIfNeeded(result Inventory) error {
	if result.PartialReason == "" {
		return nil
	}
	kind := core.PartialAnalysis
	if result.PartialReason == "context canceled" {
		kind = core.Cancelled
	}
	return core.NewError(kind, "web.inventory", result.PartialReason, nil, false)
}
func checkInventoryContext(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		kind := core.Cancelled
		if err == context.DeadlineExceeded {
			kind = core.Timeout
		}
		return core.NewError(kind, "web.inventory", err.Error(), err, false)
	}
	return nil
}
func invalidInventory(message string, cause error) error {
	return core.NewError(core.InvalidInput, "web.inventory", message, cause, false)
}
func canonicalURL(target scope.NormalizedURL) string {
	port := target.Port
	host := target.Hostname
	return fmt.Sprintf("%s://%s:%d%s", target.Scheme, host, port, target.Path)
}
func queryKeys(u *url.URL) []string {
	values := u.Query()
	keys := make([]string, 0, len(values))
	for key := range values {
		if key != "" && !containsControl(key) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	return keys
}
func canonicalHeaderKey(headers map[string][]string, lower string) string {
	for key := range headers {
		if strings.ToLower(strings.TrimSpace(key)) == lower {
			return key
		}
	}
	return lower
}
func canonicalHeaderName(name string) string {
	parts := strings.Split(strings.ToLower(name), "-")
	for i, part := range parts {
		if part != "" {
			parts[i] = strings.ToUpper(part[:1]) + part[1:]
		}
	}
	return strings.Join(parts, "-")
}
func sanitizeHeaderValue(value string, max int64) string {
	value = boundedText(value, max)
	return boundedText(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\t' {
			return -1
		}
		return r
	}, strings.TrimSpace(value)), max)
}
func boundedText(value string, max int64) string {
	if max <= 0 {
		return ""
	}
	if int64(len(value)) <= max && utf8.ValidString(value) {
		return value
	}
	limit := int(max)
	var builder strings.Builder
	builder.Grow(limit)
	for len(value) > 0 && builder.Len() < limit {
		r, size := utf8.DecodeRuneInString(value)
		if r == utf8.RuneError && size == 1 {
			r = utf8.RuneError
		}
		runeBytes := utf8.RuneLen(r)
		if runeBytes < 0 || builder.Len()+runeBytes > limit {
			break
		}
		builder.WriteRune(r)
		value = value[size:]
	}
	return builder.String()
}
func containsControl(value string) bool {
	for _, r := range value {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}
func normalizeMethod(method string) string {
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		return "GET"
	}
	return boundedText(method, 16)
}
func isControl(name string) bool {
	switch name {
	case "input", "textarea", "select", "button", "option":
		return true
	}
	return false
}
func hasAttr(attrs map[string]string, key string) bool { _, ok := attrs[key]; return ok }
func Smap(key, value string) map[string]string         { return map[string]string{key: value} }

func tagEnd(body []byte, start int) (int, bool) {
	quote := byte(0)
	for i := start; i < len(body); i++ {
		if quote != 0 {
			if body[i] == quote {
				quote = 0
			}
			continue
		}
		if body[i] == '\'' || body[i] == '"' {
			quote = body[i]
			continue
		}
		if body[i] == '>' {
			return i, true
		}
	}
	return 0, false
}
func parseTag(raw []byte) (string, map[string]string, bool, bool) {
	text := strings.TrimSpace(string(raw))
	closing := strings.HasPrefix(text, "/")
	if closing {
		text = strings.TrimSpace(text[1:])
	}
	if text == "" {
		return "", nil, closing, true
	}
	nameEnd := 0
	for nameEnd < len(text) && !unicode.IsSpace(rune(text[nameEnd])) && text[nameEnd] != '/' {
		nameEnd++
	}
	name := strings.ToLower(text[:nameEnd])
	attrs := make(map[string]string)
	malformed := name == ""
	for i := nameEnd; i < len(text); {
		for i < len(text) && (unicode.IsSpace(rune(text[i])) || text[i] == '/') {
			i++
		}
		if i >= len(text) {
			break
		}
		start := i
		for i < len(text) && !unicode.IsSpace(rune(text[i])) && text[i] != '=' && text[i] != '/' {
			i++
		}
		key := strings.ToLower(text[start:i])
		if key == "" {
			malformed = true
			i++
			continue
		}
		for i < len(text) && unicode.IsSpace(rune(text[i])) {
			i++
		}
		value := ""
		if i < len(text) && text[i] == '=' {
			i++
			for i < len(text) && unicode.IsSpace(rune(text[i])) {
				i++
			}
			if i < len(text) && (text[i] == '\'' || text[i] == '"') {
				quote := text[i]
				i++
				start = i
				for i < len(text) && text[i] != quote {
					i++
				}
				if i >= len(text) {
					malformed = true
					value = text[start:]
				} else {
					value = text[start:i]
					i++
				}
			} else {
				start = i
				for i < len(text) && !unicode.IsSpace(rune(text[i])) && text[i] != '/' {
					i++
				}
				value = text[start:i]
			}
		}
		if _, exists := attrs[key]; exists {
			malformed = true
		} else {
			attrs[key] = value
		}
	}
	return name, attrs, closing, malformed
}
func bytesHasPrefixFold(value, prefix []byte) bool {
	if len(value) < len(prefix) {
		return false
	}
	return strings.EqualFold(string(value[:len(prefix)]), string(prefix))
}
func indexFold(value, needle []byte) int {
	lower := strings.ToLower(string(value))
	return strings.Index(lower, strings.ToLower(string(needle)))
}
