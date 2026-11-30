// Package tui contains bounded Bubble Tea presentation models.
package tui

import (
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/pinoylinuxph/ctfkited/internal/core"
	"github.com/pinoylinuxph/ctfkited/internal/event"
)

const (
	defaultRefreshInterval = 250 * time.Millisecond
	minRefreshInterval     = 50 * time.Millisecond
	maxRefreshInterval     = 2 * time.Second
	defaultRecentFindings  = 50
	maxRecentFindings      = 100
	defaultMaxMetrics      = 64
	maxSummaryBytes        = 16 * 1024
)

// SummaryConfig controls bounded summary-model state and refresh cadence.
type SummaryConfig struct {
	RefreshInterval   time.Duration
	MaxRecentFindings int
	MaxMetrics        int
}

// DefaultSummaryConfig returns the documented V1 defaults.
func DefaultSummaryConfig() SummaryConfig {
	return SummaryConfig{
		RefreshInterval:   defaultRefreshInterval,
		MaxRecentFindings: defaultRecentFindings,
		MaxMetrics:        defaultMaxMetrics,
	}
}

// EventMsg carries one validated event for the Bubble Tea update loop.
type EventMsg struct {
	Envelope event.Envelope
}

// ContextMsg supplies run context that is not part of the event envelope.
type ContextMsg struct {
	Context SummaryContext
}

// RefreshMsg marks the end of one coalesced refresh interval.
type RefreshMsg struct {
	At time.Time
}

// SummaryContext contains bounded operator-visible run context supplied by the
// command layer, without giving the model ownership of configuration or state.
type SummaryContext struct {
	Application     string
	Mode            core.Mode
	CurrentTarget   string
	CurrentArtifact string
}

type findingView struct {
	typeName     string
	summary      string
	severity     string
	verification string
}

// SummarySnapshot is a defensive read-only projection useful to later panels
// and tests. Slices and maps are copied so callers cannot mutate model state.
type SummarySnapshot struct {
	Application        string
	Mode               core.Mode
	CurrentTarget      string
	CurrentArtifact    string
	SessionID          string
	TaskID             string
	AnalyzerID         string
	Status             core.Status
	Stage              string
	ElapsedMillis      int64
	ProgressCompleted  int64
	ProgressTotal      int64
	HasProgress        bool
	FindingCount       int
	FlagCandidateCount int64
	WarningCount       int
	ErrorCount         int
	ArtifactCount      int
	Metrics            map[string]int64
	RecentFindings     []string
	PendingRefresh     bool
	RefreshCount       uint64
	LastEventSequence  uint64
	LastError          string
	FindingsTruncated  bool
}

// SummaryModel is the bounded V1 dashboard summary projection. It does not
// own persistence, terminal state, lifecycle decisions, or cancellation.
type SummaryModel struct {
	config             SummaryConfig
	application        string
	mode               core.Mode
	currentTarget      string
	currentArtifact    string
	sessionID          core.SessionID
	taskID             core.TaskID
	analyzerID         core.AnalyzerID
	status             core.Status
	stage              string
	elapsedMillis      int64
	progressCompleted  int64
	progressTotal      int64
	hasProgress        bool
	findingCount       int
	flagCandidateCount int64
	warningCount       int
	errorCount         int
	artifactCount      int
	metrics            map[string]int64
	metricUnits        map[string]string
	recentFindings     []findingView
	pendingRefresh     bool
	refreshCount       uint64
	lastRefresh        time.Time
	lastEventSequence  uint64
	lastError          string
	terminal           bool
	identitySet        bool
	findingsTruncated  bool
}

// NewSummaryModel constructs a validated, empty summary model.
func NewSummaryModel(config SummaryConfig) (*SummaryModel, error) {
	if config.RefreshInterval == 0 {
		config.RefreshInterval = defaultRefreshInterval
	}
	if config.RefreshInterval < minRefreshInterval || config.RefreshInterval > maxRefreshInterval {
		return nil, fmt.Errorf("summary refresh interval is outside the supported bounds")
	}
	if config.MaxRecentFindings == 0 {
		config.MaxRecentFindings = defaultRecentFindings
	}
	if config.MaxRecentFindings < 1 || config.MaxRecentFindings > maxRecentFindings {
		return nil, fmt.Errorf("summary finding history limit is outside the supported bounds")
	}
	if config.MaxMetrics == 0 {
		config.MaxMetrics = defaultMaxMetrics
	}
	if config.MaxMetrics < 1 || config.MaxMetrics > defaultMaxMetrics {
		return nil, fmt.Errorf("summary metric limit is outside the supported bounds")
	}
	return &SummaryModel{
		config:      config,
		application: "CTFKited",
		status:      core.StatusPending,
		metrics:     make(map[string]int64),
		metricUnits: make(map[string]string),
	}, nil
}

// Init schedules one bounded refresh tick. The application owns the program
// and terminal; this command only supplies a message to the model loop.
func (model *SummaryModel) Init() tea.Cmd {
	if model == nil {
		return nil
	}
	return model.refreshCommand()
}

// Update applies one event or refresh message without performing side effects.
func (model *SummaryModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	if model == nil {
		return model, nil
	}
	switch value := message.(type) {
	case ContextMsg:
		if err := model.ApplyContext(value.Context); err != nil {
			model.lastError = "context rejected"
		}
		return model, nil
	case EventMsg:
		if err := model.ApplyEvent(value.Envelope); err != nil {
			model.lastError = "event rejected"
		}
		return model, nil
	case RefreshMsg:
		if !value.At.IsZero() {
			model.lastRefresh = value.At
		}
		model.pendingRefresh = false
		model.refreshCount++
		return model, model.refreshCommand()
	default:
		return model, nil
	}
}

// ApplyEvent validates and projects one event. Invalid events do not mutate
// model state and return a safe error to the caller.
func (model *SummaryModel) ApplyEvent(envelope event.Envelope) error {
	if model == nil {
		return fmt.Errorf("summary model is unavailable")
	}
	if model.terminal {
		return fmt.Errorf("summary model already has a terminal outcome")
	}
	sanitized, err := event.Sanitize(envelope)
	if err != nil {
		return err
	}
	if model.identitySet {
		if sanitized.SessionID != model.sessionID || sanitized.TaskID != model.taskID || sanitized.AnalyzerID != model.analyzerID {
			return fmt.Errorf("summary event identity does not match the active run")
		}
		if sanitized.Sequence <= model.lastEventSequence {
			return fmt.Errorf("summary event sequence is not increasing")
		}
	} else {
		model.identitySet = true
		model.sessionID = sanitized.SessionID
		model.taskID = sanitized.TaskID
		model.analyzerID = sanitized.AnalyzerID
	}
	model.lastEventSequence = sanitized.Sequence
	model.pendingRefresh = true

	switch sanitized.Type {
	case event.TypeStarted:
		model.applyLifecycle(sanitized.Payload.Lifecycle)
	case event.TypeProgress:
		model.applyProgress(sanitized.Payload.Progress)
	case event.TypeMetric:
		model.applyMetric(sanitized.Payload.Metric)
	case event.TypeFinding:
		model.applyFinding(sanitized.Payload.Finding)
	case event.TypeWarning:
		model.warningCount++
	case event.TypeError:
		model.errorCount++
	case event.TypeArtifact:
		model.artifactCount++
	case event.TypeHeartbeat:
		model.applyHeartbeat(sanitized.Payload.Heartbeat)
	case event.TypeCompleted, event.TypeFailed, event.TypeCancelled:
		model.applyLifecycle(sanitized.Payload.Lifecycle)
		model.terminal = true
	}
	return nil
}

// ApplyContext sets the bounded run context displayed by the summary.
func (model *SummaryModel) ApplyContext(context SummaryContext) error {
	if model == nil {
		return fmt.Errorf("summary model is unavailable")
	}
	if context.Mode != "" && !core.IsKnownMode(context.Mode) {
		return fmt.Errorf("summary execution mode is unknown")
	}
	model.application = safeText(context.Application, 128)
	if model.application == "" {
		model.application = "CTFKited"
	}
	model.mode = context.Mode
	model.currentTarget = safeText(context.CurrentTarget, 256)
	model.currentArtifact = safeText(context.CurrentArtifact, 256)
	return nil
}

func (model *SummaryModel) applyLifecycle(payload *event.LifecyclePayload) {
	if payload == nil {
		return
	}
	model.status = payload.Status
	if payload.Result != nil {
		keys := make([]string, 0, len(payload.Result.Metrics))
		for key := range payload.Result.Metrics {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			model.storeMetric(key, payload.Result.Metrics[key], "")
		}
	}
}

func (model *SummaryModel) applyProgress(payload *event.ProgressPayload) {
	if payload == nil {
		return
	}
	model.stage = safeText(payload.Stage, 256)
	model.progressCompleted = payload.Completed
	model.progressTotal = payload.Total
	model.hasProgress = true
	if payload.ElapsedMillis > model.elapsedMillis {
		model.elapsedMillis = payload.ElapsedMillis
	}
}

func (model *SummaryModel) applyHeartbeat(payload *event.HeartbeatPayload) {
	if payload == nil {
		return
	}
	if payload.Stage != "" {
		model.stage = safeText(payload.Stage, 256)
	}
	if payload.ElapsedMillis > model.elapsedMillis {
		model.elapsedMillis = payload.ElapsedMillis
	}
}

func (model *SummaryModel) applyMetric(payload *event.MetricPayload) {
	if payload == nil {
		return
	}
	model.storeMetric(payload.Key, payload.Value, payload.Unit)
}

func (model *SummaryModel) storeMetric(key string, value int64, unit string) {
	key = safeText(key, 128)
	if key == "" {
		return
	}
	if _, exists := model.metrics[key]; !exists && len(model.metrics) >= model.config.MaxMetrics {
		return
	}
	model.metrics[key] = value
	if unit != "" {
		model.metricUnits[key] = safeText(unit, 64)
	}
	if key == "flag_candidates" && value >= 0 {
		model.flagCandidateCount = value
	}
}

func (model *SummaryModel) applyFinding(finding *core.Finding) {
	if finding == nil {
		return
	}
	model.findingCount++
	model.recentFindings = append(model.recentFindings, findingView{
		typeName:     safeText(finding.Type, 96),
		summary:      safeText(finding.Summary, 256),
		severity:     safeText(string(finding.Severity), 32),
		verification: safeText(string(finding.VerificationStatus), 32),
	})
	if excess := len(model.recentFindings) - model.config.MaxRecentFindings; excess > 0 {
		model.findingsTruncated = true
		model.recentFindings = append([]findingView(nil), model.recentFindings[excess:]...)
	}
}

func (model *SummaryModel) refreshCommand() tea.Cmd {
	interval := model.config.RefreshInterval
	return tea.Tick(interval, func(at time.Time) tea.Msg { return RefreshMsg{At: at} })
}

// PendingRefresh reports whether a model update is waiting for the next tick.
func (model *SummaryModel) PendingRefresh() bool {
	return model != nil && model.pendingRefresh
}

// Snapshot returns a defensive projection of current summary state.
func (model *SummaryModel) Snapshot() SummarySnapshot {
	if model == nil {
		return SummarySnapshot{}
	}
	recent := make([]string, 0, len(model.recentFindings))
	for _, finding := range model.recentFindings {
		recent = append(recent, finding.summary)
	}
	metrics := make(map[string]int64, len(model.metrics))
	for key, value := range model.metrics {
		metrics[key] = value
	}
	return SummarySnapshot{
		Application:        model.application,
		Mode:               model.mode,
		CurrentTarget:      model.currentTarget,
		CurrentArtifact:    model.currentArtifact,
		SessionID:          string(model.sessionID),
		TaskID:             string(model.taskID),
		AnalyzerID:         string(model.analyzerID),
		Status:             model.status,
		Stage:              model.stage,
		ElapsedMillis:      model.elapsedMillis,
		ProgressCompleted:  model.progressCompleted,
		ProgressTotal:      model.progressTotal,
		HasProgress:        model.hasProgress,
		FindingCount:       model.findingCount,
		FlagCandidateCount: model.flagCandidateCount,
		WarningCount:       model.warningCount,
		ErrorCount:         model.errorCount,
		ArtifactCount:      model.artifactCount,
		Metrics:            metrics,
		RecentFindings:     recent,
		PendingRefresh:     model.pendingRefresh,
		RefreshCount:       model.refreshCount,
		LastEventSequence:  model.lastEventSequence,
		LastError:          model.lastError,
		FindingsTruncated:  model.findingsTruncated,
	}
}

// View renders the bounded summary. It deliberately uses text labels instead
// of color as the semantic channel; later TUI units may add optional styling.
func (model *SummaryModel) View() string {
	if model == nil {
		return "summary unavailable"
	}
	var builder strings.Builder
	writeLine := func(format string, values ...any) {
		if builder.Len() >= maxSummaryBytes {
			return
		}
		builder.WriteString(fmt.Sprintf(format, values...))
		builder.WriteByte('\n')
	}
	writeLine("%s summary", safeText(model.application, 128))
	writeLine("session=%s task=%s analyzer=%s", safeText(string(model.sessionID), 128), safeText(string(model.taskID), 128), safeText(string(model.analyzerID), 128))
	writeLine("mode=%s target=%s artifact=%s", safeText(string(model.mode), 32), safeText(model.currentTarget, 256), safeText(model.currentArtifact, 256))
	writeLine("state=%s stage=%s elapsed=%dms", model.status, safeText(model.stage, 256), model.elapsedMillis)
	if model.hasProgress {
		if model.progressTotal > 0 {
			percent := (model.progressCompleted * 100) / model.progressTotal
			if percent < 0 {
				percent = 0
			}
			if percent > 100 {
				percent = 100
			}
			writeLine("progress=%d/%d (%d%%)", model.progressCompleted, model.progressTotal, percent)
		} else {
			writeLine("progress=%d (open-ended)", model.progressCompleted)
		}
	}
	writeLine("counts=findings:%d flags:%d warnings:%d errors:%d artifacts:%d", model.findingCount, model.flagCandidateCount, model.warningCount, model.errorCount, model.artifactCount)

	keys := make([]string, 0, len(model.metrics))
	for key := range model.metrics {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		writeLine("metric=%s value=%d", safeText(key, 128), model.metrics[key])
	}
	for _, finding := range model.recentFindings {
		writeLine("finding type=%s severity=%s verification=%s summary=%s", finding.typeName, finding.severity, finding.verification, finding.summary)
	}
	if model.findingsTruncated {
		writeLine("history=older findings omitted")
	}
	if model.lastError != "" {
		writeLine("presentation=%s", safeText(model.lastError, 128))
	}
	return boundOutput(builder.String(), maxSummaryBytes)
}

func boundOutput(value string, maxBytes int) string {
	if len(value) <= maxBytes && utf8.ValidString(value) {
		return value
	}
	var builder strings.Builder
	for _, character := range value {
		width := utf8.RuneLen(character)
		if width < 1 || builder.Len()+width > maxBytes-4 {
			break
		}
		builder.WriteRune(character)
	}
	return builder.String() + "...\n"
}

func safeText(value string, maxBytes int) string {
	if maxBytes < 4 {
		maxBytes = 4
	}
	value = strings.Map(func(character rune) rune {
		if unicode.IsControl(character) || isBidiControl(character) {
			return ' '
		}
		if character == utf8.RuneError {
			return '\ufffd'
		}
		return character
	}, value)
	if lipgloss.Width(value) <= maxBytes && len(value) <= maxBytes {
		return value
	}
	var builder strings.Builder
	for _, character := range value {
		width := utf8.RuneLen(character)
		if width < 1 || builder.Len()+width > maxBytes-3 {
			break
		}
		builder.WriteRune(character)
	}
	return builder.String() + "..."
}

func isBidiControl(character rune) bool {
	return (character >= 0x202a && character <= 0x202e) || (character >= 0x2066 && character <= 0x2069)
}

var _ tea.Model = (*SummaryModel)(nil)
