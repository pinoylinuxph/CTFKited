package forensic

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	minPrintableStringBytes  = 4
	maxPrintableStringBytes  = 4096
	maxStringObservations    = 4096
	maxEmbeddedSignatures    = 256
	maxFlagPatterns          = 64
	maxCandidateObservations = 10000
	defaultMaxCandidates     = 128
)

// ScanOptions controls bounded optional observations on one inspected input.
// Patterns are regular expressions supplied by already-resolved configuration.
type ScanOptions struct {
	Patterns      []string
	MaxCandidates int64
}

// StringObservation is a bounded printable-ASCII run from the inspected
// input. Offset and Length are byte coordinates, not decoded character counts.
type StringObservation struct {
	Value     string             `json:"value"`
	Offset    int64              `json:"offset"`
	Length    int64              `json:"length"`
	Encoding  string             `json:"encoding"`
	Truncated bool               `json:"truncated,omitempty"`
	Evidence  []core.EvidenceRef `json:"evidence,omitempty"`
}

// FlagCandidate is an unverified regex observation over one retained string.
// Persistence and cross-input merging belong to later storage units.
type FlagCandidate struct {
	NormalizedValue    string                  `json:"normalized_value"`
	OriginalValue      string                  `json:"original_value"`
	Offset             int64                   `json:"offset"`
	Length             int64                   `json:"length"`
	Confidence         core.Confidence         `json:"confidence"`
	VerificationStatus core.VerificationStatus `json:"verification_status"`
	Evidence           []core.EvidenceRef      `json:"evidence,omitempty"`
}

type compiledPattern struct {
	pattern *regexp.Regexp
}

type scanState struct {
	patterns       []compiledPattern
	maxCandidates  int64
	strings        []StringObservation
	magic          []MagicObservation
	candidates     []FlagCandidate
	stringValue    []byte
	stringStart    int64
	stringLength   int64
	stringTruncate bool
	offset         int64
	tail           []byte
	seenMagic      map[string]struct{}
	seenCandidates map[string]struct{}
}

func newScanState(options ScanOptions) (*scanState, error) {
	if options.MaxCandidates < 0 {
		return nil, invalidInput("the candidate limit cannot be negative", nil)
	}
	if options.MaxCandidates > maxCandidateObservations {
		return nil, invalidInput("the candidate limit exceeds the approved bound", nil)
	}
	maxCandidates := options.MaxCandidates
	if maxCandidates == 0 {
		maxCandidates = defaultMaxCandidates
	}
	if len(options.Patterns) > maxFlagPatterns {
		return nil, invalidInput("too many flag patterns", nil)
	}
	state := &scanState{
		maxCandidates:  maxCandidates,
		seenMagic:      make(map[string]struct{}),
		seenCandidates: make(map[string]struct{}),
	}
	for _, expression := range options.Patterns {
		if expression == "" || len(expression) > maxPrintableStringBytes {
			return nil, invalidInput("a flag pattern is empty or too large", nil)
		}
		pattern, err := regexp.Compile(expression)
		if err != nil {
			return nil, invalidInput("a flag pattern is invalid", err)
		}
		state.patterns = append(state.patterns, compiledPattern{pattern: pattern})
	}
	return state, nil
}

func (state *scanState) consume(chunk []byte) {
	for _, value := range chunk {
		position := state.offset
		state.offset++
		state.consumeByte(position, value)
	}
}

func (state *scanState) consumeByte(position int64, value byte) {
	state.tail = append(state.tail, value)
	maxTail := maxSignatureLength()
	if len(state.tail) > maxTail {
		state.tail = state.tail[len(state.tail)-maxTail:]
	}
	for _, candidate := range signatures {
		if len(state.magic) >= maxEmbeddedSignatures || len(state.tail) < len(candidate.bytes) {
			continue
		}
		start := len(state.tail) - len(candidate.bytes)
		if !hasBytesAt(state.tail, start, candidate.bytes) {
			continue
		}
		offset := position - int64(len(candidate.bytes)) + 1
		key := candidate.name + ":" + boundedInteger(offset)
		if _, exists := state.seenMagic[key]; exists {
			continue
		}
		state.seenMagic[key] = struct{}{}
		state.magic = append(state.magic, MagicObservation{
			Name:           candidate.name,
			Offset:         offset,
			Length:         int64(len(candidate.bytes)),
			SignatureHex:   boundedHex(candidate.bytes),
			Classification: candidate.classification,
		})
	}

	if isPrintableASCII(value) {
		if len(state.strings) >= maxStringObservations && state.stringLength == 0 {
			return
		}
		if state.stringLength == 0 {
			state.stringStart = position
		}
		if len(state.strings) < maxStringObservations {
			if len(state.stringValue) < maxPrintableStringBytes {
				state.stringValue = append(state.stringValue, value)
			} else {
				state.stringTruncate = true
			}
		}
		state.stringLength++
		return
	}
	state.finishString()
}

func (state *scanState) finish() {
	state.finishString()
}

func (state *scanState) finishString() {
	if state.stringLength == 0 {
		return
	}
	if state.stringLength >= minPrintableStringBytes && len(state.strings) < maxStringObservations {
		observation := StringObservation{
			Value:     string(state.stringValue),
			Offset:    state.stringStart,
			Length:    state.stringLength,
			Encoding:  "ascii",
			Truncated: state.stringTruncate || state.stringLength > int64(len(state.stringValue)),
		}
		state.strings = append(state.strings, observation)
		state.matchPatterns(observation)
	}
	state.stringValue = state.stringValue[:0]
	state.stringLength = 0
	state.stringStart = 0
	state.stringTruncate = false
}

func (state *scanState) matchPatterns(observation StringObservation) {
	if len(state.patterns) == 0 || int64(len(state.candidates)) >= state.maxCandidates {
		return
	}
	for _, compiled := range state.patterns {
		matches := compiled.pattern.FindAllStringIndex(observation.Value, -1)
		for _, match := range matches {
			if match[0] < 0 || match[1] <= match[0] || int64(len(state.candidates)) >= state.maxCandidates {
				return
			}
			value := observation.Value[match[0]:match[1]]
			normalized := strings.ToLower(strings.TrimSpace(value))
			if normalized == "" {
				continue
			}
			key := normalized
			if _, exists := state.seenCandidates[key]; exists {
				continue
			}
			state.seenCandidates[key] = struct{}{}
			state.candidates = append(state.candidates, FlagCandidate{
				NormalizedValue:    normalized,
				OriginalValue:      value,
				Offset:             observation.Offset + int64(match[0]),
				Length:             int64(match[1] - match[0]),
				Confidence:         core.ConfidenceLow,
				VerificationStatus: core.VerificationUnverified,
			})
		}
	}
}

func (state *scanState) observations() ([]StringObservation, []MagicObservation, []FlagCandidate) {
	state.finish()
	return append([]StringObservation(nil), state.strings...), append([]MagicObservation(nil), state.magic...), append([]FlagCandidate(nil), state.candidates...)
}

func attachEvidence(hash string, stringsFound []StringObservation, magic []MagicObservation, candidates []FlagCandidate) ([]StringObservation, []MagicObservation, []FlagCandidate) {
	for index := range stringsFound {
		stringsFound[index].Evidence = []core.EvidenceRef{byteRangeEvidence(hash, "printable-string", stringsFound[index].Offset, stringsFound[index].Length)}
	}
	for index := range magic {
		magic[index].Evidence = []core.EvidenceRef{byteRangeEvidence(hash, "embedded-signature", magic[index].Offset, magic[index].Length)}
	}
	for index := range candidates {
		candidates[index].Evidence = []core.EvidenceRef{byteRangeEvidence(hash, "flag-pattern", candidates[index].Offset, candidates[index].Length)}
	}
	return stringsFound, magic, candidates
}

func byteRangeEvidence(hash, method string, offset, length int64) core.EvidenceRef {
	return core.EvidenceRef{Kind: core.EvidenceByteRange, Reference: boundedText(hash, 128), Method: boundedText(method, 64), Location: "offset=" + boundedInteger(offset) + " length=" + boundedInteger(length)}
}

func isPrintableASCII(value byte) bool {
	return value >= 0x20 && value <= 0x7e
}

func maxSignatureLength() int {
	maximum := 1
	for _, candidate := range signatures {
		if len(candidate.bytes) > maximum {
			maximum = len(candidate.bytes)
		}
	}
	return maximum
}

func boundedInteger(value int64) string {
	return strconv.FormatInt(value, 10)
}

func boundedHex(values []byte) string {
	const hexDigits = "0123456789abcdef"
	result := make([]byte, len(values)*2)
	for index, value := range values {
		result[index*2] = hexDigits[value>>4]
		result[index*2+1] = hexDigits[value&0x0f]
	}
	return string(result)
}
