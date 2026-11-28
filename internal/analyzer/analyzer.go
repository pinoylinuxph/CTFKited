// Package analyzer defines the side-effect-free analyzer contract and its
// descriptive request/capability types.
package analyzer

import (
	"context"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	maxDeclarationItems = 64
	maxTokenLength      = 128
	maxTextLength       = 4096
	maxVersionLength    = 64
)

// InputType identifies the kind of input an analyzer accepts. It is an open
// vocabulary so category-specific analyzers can add types without changing
// this package.
type InputType string

// RuntimeCapability identifies a runtime feature available to an analyzer.
// Values are declared by the application and are not executable instructions.
type RuntimeCapability string

// ConfigSchema describes the versioned configuration contract an analyzer
// consumes. Hash is an optional digest of the effective redacted schema.
type ConfigSchema struct {
	Version string `json:"version"`
	Hash    string `json:"hash,omitempty"`
}

// Capabilities is the immutable declaration an analyzer registers with the
// application. It contains descriptions only; it never carries service
// handles, commands, targets, credentials, or mutable application state.
type Capabilities struct {
	AcceptedInputTypes          []InputType         `json:"accepted_input_types"`
	SupportedModes              []core.Mode         `json:"supported_modes"`
	RequiredRuntimeCapabilities []RuntimeCapability `json:"required_runtime_capabilities"`
	OptionalRuntimeCapabilities []RuntimeCapability `json:"optional_runtime_capabilities"`
	ConfigSchema                ConfigSchema        `json:"config_schema"`
}

// InputDescription identifies bounded metadata for one validated input. The
// reference is descriptive and is resolved by the owning execution layer.
type InputDescription struct {
	Type      InputType `json:"type"`
	Reference string    `json:"reference,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	SizeBytes int64     `json:"size_bytes,omitempty"`
	MediaType string    `json:"media_type,omitempty"`
}

// LimitDescription contains already-resolved non-negative budgets. The
// policy layer owns hard ceilings; this package only rejects impossible
// negative values and integer overflow sentinels.
type LimitDescription struct {
	MaxBytes       int64 `json:"max_bytes,omitempty"`
	MaxItems       int64 `json:"max_items,omitempty"`
	MaxRequests    int64 `json:"max_requests,omitempty"`
	TimeoutSeconds int64 `json:"timeout_seconds,omitempty"`
}

// ConfigField is a redacted configuration description. Value must already be
// safe for persistence and diagnostics; raw secrets are never accepted here.
type ConfigField struct {
	Name  string `json:"name"`
	Value string `json:"value,omitempty"`
}

// ConfigurationDescription carries the effective redacted configuration
// description passed to validation and analysis.
type ConfigurationDescription struct {
	SchemaVersion  string        `json:"schema_version"`
	Hash           string        `json:"hash,omitempty"`
	RedactedFields []ConfigField `json:"redacted_fields,omitempty"`
}

// ValidationRequest contains only immutable descriptions. Validate must not
// create files, emit events, access persistence, launch processes, or use the
// network.
type ValidationRequest struct {
	Input                 InputDescription         `json:"input"`
	Mode                  core.Mode                `json:"mode"`
	Limits                LimitDescription         `json:"limits"`
	Configuration         ConfigurationDescription `json:"configuration"`
	AvailableCapabilities []RuntimeCapability      `json:"available_capabilities,omitempty"`
}

// Request is the bounded, immutable description supplied to Analyze. Effectful
// services are intentionally introduced by later execution integration units.
type Request struct {
	SessionID     core.SessionID           `json:"session_id"`
	TaskID        core.TaskID              `json:"task_id"`
	AnalyzerID    core.AnalyzerID          `json:"analyzer_id"`
	Input         InputDescription         `json:"input"`
	Mode          core.Mode                `json:"mode"`
	Limits        LimitDescription         `json:"limits"`
	Configuration ConfigurationDescription `json:"configuration"`
}

// Analyzer is the shared contract implemented by native analyzers. A
// registered implementation must keep its declaration stable after startup.
type Analyzer interface {
	ID() core.AnalyzerID
	Version() string
	Capabilities() Capabilities
	Validate(ValidationRequest) error
	Analyze(context.Context, Request) (core.Result, error)
}

// NewValidationRequest copies all slice-backed fields so the analyzer sees a
// stable request even if the caller later mutates its input values.
func NewValidationRequest(input InputDescription, mode core.Mode, limits LimitDescription, configuration ConfigurationDescription, available []RuntimeCapability) ValidationRequest {
	return ValidationRequest{
		Input:                 input,
		Mode:                  mode,
		Limits:                limits,
		Configuration:         cloneConfiguration(configuration),
		AvailableCapabilities: append([]RuntimeCapability(nil), available...),
	}
}

// NewRequest copies all slice-backed fields so the analyzer sees a stable
// request even if the caller later mutates its input values.
func NewRequest(sessionID core.SessionID, taskID core.TaskID, analyzerID core.AnalyzerID, input InputDescription, mode core.Mode, limits LimitDescription, configuration ConfigurationDescription) Request {
	return Request{
		SessionID:     sessionID,
		TaskID:        taskID,
		AnalyzerID:    analyzerID,
		Input:         input,
		Mode:          mode,
		Limits:        limits,
		Configuration: cloneConfiguration(configuration),
	}
}

// Clone returns a defensive copy of the validation request.
func (request ValidationRequest) Clone() ValidationRequest {
	request.Configuration = cloneConfiguration(request.Configuration)
	request.AvailableCapabilities = append([]RuntimeCapability(nil), request.AvailableCapabilities...)
	return request
}

// Clone returns a defensive copy of the analysis request.
func (request Request) Clone() Request {
	request.Configuration = cloneConfiguration(request.Configuration)
	return request
}

// Clone returns a defensive copy of the capability declaration.
func (capabilities Capabilities) Clone() Capabilities {
	capabilities.AcceptedInputTypes = append([]InputType(nil), capabilities.AcceptedInputTypes...)
	capabilities.SupportedModes = append([]core.Mode(nil), capabilities.SupportedModes...)
	capabilities.RequiredRuntimeCapabilities = append([]RuntimeCapability(nil), capabilities.RequiredRuntimeCapabilities...)
	capabilities.OptionalRuntimeCapabilities = append([]RuntimeCapability(nil), capabilities.OptionalRuntimeCapabilities...)
	return capabilities
}

// ValidateCapabilities validates an analyzer declaration before registration.
func ValidateCapabilities(capabilities Capabilities) error {
	if len(capabilities.AcceptedInputTypes) == 0 {
		return invalid("capability declaration", "at least one accepted input type is required")
	}
	if len(capabilities.AcceptedInputTypes) > maxDeclarationItems {
		return invalid("capability declaration", "accepted input types exceed the declaration limit")
	}
	if err := validateUniqueTokens("accepted input type", capabilities.AcceptedInputTypes); err != nil {
		return err
	}
	if len(capabilities.SupportedModes) == 0 {
		return invalid("capability declaration", "at least one supported mode is required")
	}
	if len(capabilities.SupportedModes) > maxDeclarationItems {
		return invalid("capability declaration", "supported modes exceed the declaration limit")
	}
	seenModes := make(map[core.Mode]struct{}, len(capabilities.SupportedModes))
	for _, mode := range capabilities.SupportedModes {
		if !core.IsKnownMode(mode) {
			return invalid("capability declaration", fmt.Sprintf("unsupported mode %q", mode))
		}
		if _, exists := seenModes[mode]; exists {
			return invalid("capability declaration", fmt.Sprintf("duplicate supported mode %q", mode))
		}
		seenModes[mode] = struct{}{}
	}
	if err := validateUniqueTokens("required runtime capability", capabilities.RequiredRuntimeCapabilities); err != nil {
		return err
	}
	if err := validateUniqueTokens("optional runtime capability", capabilities.OptionalRuntimeCapabilities); err != nil {
		return err
	}
	if len(capabilities.RequiredRuntimeCapabilities) > maxDeclarationItems || len(capabilities.OptionalRuntimeCapabilities) > maxDeclarationItems {
		return invalid("capability declaration", "runtime capabilities exceed the declaration limit")
	}
	optional := make(map[RuntimeCapability]struct{}, len(capabilities.OptionalRuntimeCapabilities))
	for _, capability := range capabilities.OptionalRuntimeCapabilities {
		optional[capability] = struct{}{}
	}
	for _, capability := range capabilities.RequiredRuntimeCapabilities {
		if _, exists := optional[capability]; exists {
			return invalid("capability declaration", fmt.Sprintf("runtime capability %q is both required and optional", capability))
		}
	}
	if err := validateVersion(capabilities.ConfigSchema.Version); err != nil {
		return invalid("capability declaration", "config schema version: "+err.Error())
	}
	if err := validateOptionalText(capabilities.ConfigSchema.Hash, "config schema hash"); err != nil {
		return err
	}
	return nil
}

// ValidateRequest checks generic capability compatibility before an analyzer's
// own domain-specific validation runs.
func (capabilities Capabilities) ValidateRequest(request ValidationRequest) error {
	if err := ValidateCapabilities(capabilities); err != nil {
		return err
	}
	if err := validateInputDescription(request.Input); err != nil {
		return err
	}
	if !containsInput(capabilities.AcceptedInputTypes, request.Input.Type) {
		return core.NewError(core.UnsupportedInput, "analyzer validation", "analyzer does not support the requested input type", nil, false)
	}
	if !containsMode(capabilities.SupportedModes, request.Mode) {
		return core.NewError(core.UnsupportedInput, "analyzer validation", "analyzer does not support the requested execution mode", nil, false)
	}
	if err := validateLimits(request.Limits); err != nil {
		return err
	}
	if err := validateConfiguration(request.Configuration); err != nil {
		return err
	}
	if request.Configuration.SchemaVersion != capabilities.ConfigSchema.Version {
		return core.NewError(core.InvalidInput, "analyzer validation", "configuration schema version does not match the analyzer", nil, false)
	}
	if err := validateUniqueTokens("available runtime capability", request.AvailableCapabilities); err != nil {
		return err
	}
	available := make(map[RuntimeCapability]struct{}, len(request.AvailableCapabilities))
	for _, capability := range request.AvailableCapabilities {
		available[capability] = struct{}{}
	}
	for _, capability := range capabilities.RequiredRuntimeCapabilities {
		if _, exists := available[capability]; !exists {
			return core.NewError(core.MissingDependency, "analyzer validation", "a required runtime capability is unavailable", nil, false)
		}
	}
	return nil
}

func cloneConfiguration(configuration ConfigurationDescription) ConfigurationDescription {
	configuration.RedactedFields = append([]ConfigField(nil), configuration.RedactedFields...)
	return configuration
}

func validateUniqueTokens[T ~string](label string, values []T) error {
	if len(values) > maxDeclarationItems {
		return invalid("capability declaration", label+" values exceed the declaration limit")
	}
	seen := make(map[T]struct{}, len(values))
	for _, value := range values {
		text := string(value)
		if err := validateToken(text, label); err != nil {
			return err
		}
		if _, exists := seen[value]; exists {
			return invalid("capability declaration", fmt.Sprintf("duplicate %s %q", label, text))
		}
		seen[value] = struct{}{}
	}
	return nil
}

func validateInputDescription(input InputDescription) error {
	if err := validateToken(string(input.Type), "input type"); err != nil {
		return err
	}
	if err := validateOptionalText(input.Reference, "input reference"); err != nil {
		return err
	}
	if err := validateOptionalText(input.SHA256, "input hash"); err != nil {
		return err
	}
	if err := validateOptionalText(input.MediaType, "input media type"); err != nil {
		return err
	}
	if input.SizeBytes < 0 {
		return invalid("analyzer validation", "input size cannot be negative")
	}
	return nil
}

func validateLimits(limits LimitDescription) error {
	if limits.MaxBytes < 0 || limits.MaxItems < 0 || limits.MaxRequests < 0 || limits.TimeoutSeconds < 0 {
		return invalid("analyzer validation", "limits cannot be negative")
	}
	return nil
}

func validateConfiguration(configuration ConfigurationDescription) error {
	if err := validateVersion(configuration.SchemaVersion); err != nil {
		return invalid("analyzer validation", "config schema version: "+err.Error())
	}
	if err := validateOptionalText(configuration.Hash, "configuration hash"); err != nil {
		return err
	}
	if len(configuration.RedactedFields) > maxDeclarationItems {
		return invalid("analyzer validation", "redacted configuration fields exceed the declaration limit")
	}
	seen := make(map[string]struct{}, len(configuration.RedactedFields))
	for _, field := range configuration.RedactedFields {
		if err := validateToken(field.Name, "redacted configuration field"); err != nil {
			return err
		}
		if len(field.Value) > maxTextLength || !utf8.ValidString(field.Value) {
			return invalid("analyzer validation", "redacted configuration value is invalid or too large")
		}
		if _, exists := seen[field.Name]; exists {
			return invalid("analyzer validation", fmt.Sprintf("duplicate redacted configuration field %q", field.Name))
		}
		seen[field.Name] = struct{}{}
	}
	return nil
}

func validateToken(value, label string) error {
	if value == "" || strings.TrimSpace(value) != value || !utf8.ValidString(value) {
		return invalid("capability declaration", label+" must be non-empty, trimmed UTF-8 text")
	}
	if len(value) > maxTokenLength {
		return invalid("capability declaration", label+" is too long")
	}
	return nil
}

func validateOptionalText(value, label string) error {
	if value == "" {
		return nil
	}
	if len(value) > maxTextLength || !utf8.ValidString(value) {
		return invalid("analyzer validation", label+" is invalid or too large")
	}
	return nil
}

func validateVersion(version string) error {
	if len(version) == 0 || len(version) > maxVersionLength || !utf8.ValidString(version) {
		return fmt.Errorf("must be a semantic version")
	}
	parts := strings.SplitN(version, "+", 2)
	coreAndPre := strings.SplitN(parts[0], "-", 2)
	coreParts := strings.Split(coreAndPre[0], ".")
	if len(coreParts) != 3 {
		return fmt.Errorf("must be a semantic version")
	}
	for _, part := range coreParts {
		if !validNumericIdentifier(part) {
			return fmt.Errorf("must be a semantic version")
		}
	}
	if len(coreAndPre) == 2 && !validIdentifierList(coreAndPre[1], true) {
		return fmt.Errorf("must be a semantic version")
	}
	if len(parts) == 2 && !validIdentifierList(parts[1], false) {
		return fmt.Errorf("must be a semantic version")
	}
	return nil
}

func validIdentifierList(value string, numericLeadingZeroRule bool) bool {
	identifiers := strings.Split(value, ".")
	if len(identifiers) == 0 {
		return false
	}
	for _, identifier := range identifiers {
		if identifier == "" {
			return false
		}
		for _, character := range identifier {
			if !(character >= '0' && character <= '9') && !(character >= 'a' && character <= 'z') && !(character >= 'A' && character <= 'Z') && character != '-' {
				return false
			}
		}
		if numericLeadingZeroRule && validNumericIdentifier(identifier) == false && allDigits(identifier) {
			return false
		}
	}
	return true
}

func validNumericIdentifier(value string) bool {
	if value == "" {
		return false
	}
	if !allDigits(value) {
		return false
	}
	return len(value) == 1 || value[0] != '0'
}

func allDigits(value string) bool {
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func containsInput(values []InputType, wanted InputType) bool {
	return contains(values, wanted)
}

func containsMode(values []core.Mode, wanted core.Mode) bool {
	return contains(values, wanted)
}

func contains[T comparable](values []T, wanted T) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func invalid(operation, message string) error {
	return core.NewError(core.InvalidInput, operation, message, nil, false)
}
