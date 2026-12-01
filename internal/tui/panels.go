package tui

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/charmbracelet/bubbles/key"
	tea "github.com/charmbracelet/bubbletea"

	"github.com/pinoylinuxph/ctfkited/internal/core"
)

const (
	defaultPanelFindingsPageSize = 25
	maxPanelFindingsPageSize     = 100
	defaultPanelDetailBytes      = 8 * 1024
	maxPanelDetailBytes          = 16 * 1024
	defaultPanelEvidenceRefs     = 16
	maxPanelEvidenceRefs         = 32
	defaultPanelLogLines         = 50
	maxPanelLogLines             = 200
	defaultPanelLogLineBytes     = 2 * 1024
	maxPanelLogLineBytes         = 4 * 1024
	defaultPanelLogPageBytes     = 32 * 1024
	maxPanelLogPageBytes         = 64 * 1024
	defaultPanelCursorBytes      = 256
	maxPanelCursorBytes          = 512
	maxPanelPageHistory          = 64
	maxPanelViewBytes            = 64 * 1024
)

var panelSensitivePattern = regexp.MustCompile(`(?i)\b(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)\b(\s*[:=]\s*)([^;\r\n,]+)`)
var panelURLCredentialPattern = regexp.MustCompile(`(?i)(://)[^\s/@:]+:[^\s/@]+@`)

// PanelID identifies one bounded dashboard panel.
type PanelID string

const (
	PanelSummary  PanelID = "summary"
	PanelFindings PanelID = "findings"
	PanelDetail   PanelID = "detail"
	PanelLogs     PanelID = "logs"
	PanelHelp     PanelID = "help"
)

// PanelConfig controls all panel-side retention and rendering bounds.
type PanelConfig struct {
	FindingsPageSize   int
	DetailBytes        int
	EvidenceReferences int
	LogLines           int
	LogLineBytes       int
	LogPageBytes       int
	CursorBytes        int
}

// DefaultPanelConfig returns the approved V1 panel bounds.
func DefaultPanelConfig() PanelConfig {
	return PanelConfig{
		FindingsPageSize:   defaultPanelFindingsPageSize,
		DetailBytes:        defaultPanelDetailBytes,
		EvidenceReferences: defaultPanelEvidenceRefs,
		LogLines:           defaultPanelLogLines,
		LogLineBytes:       defaultPanelLogLineBytes,
		LogPageBytes:       defaultPanelLogPageBytes,
		CursorBytes:        defaultPanelCursorBytes,
	}
}

func validatePanelConfig(config PanelConfig) error {
	if config.FindingsPageSize < 1 || config.FindingsPageSize > maxPanelFindingsPageSize {
		return fmt.Errorf("findings page size is outside the supported bounds")
	}
	if config.DetailBytes < 1 || config.DetailBytes > maxPanelDetailBytes {
		return fmt.Errorf("finding detail size is outside the supported bounds")
	}
	if config.EvidenceReferences < 1 || config.EvidenceReferences > maxPanelEvidenceRefs {
		return fmt.Errorf("evidence reference limit is outside the supported bounds")
	}
	if config.LogLines < 1 || config.LogLines > maxPanelLogLines {
		return fmt.Errorf("log line limit is outside the supported bounds")
	}
	if config.LogLineBytes < 1 || config.LogLineBytes > maxPanelLogLineBytes {
		return fmt.Errorf("log line size is outside the supported bounds")
	}
	if config.LogPageBytes < 1 || config.LogPageBytes > maxPanelLogPageBytes {
		return fmt.Errorf("log page size is outside the supported bounds")
	}
	if config.CursorBytes < 1 || config.CursorBytes > maxPanelCursorBytes {
		return fmt.Errorf("cursor size is outside the supported bounds")
	}
	return nil
}

// PanelContext binds page responses and intents to one active run.
type PanelContext struct {
	SessionID  core.SessionID
	TaskID     core.TaskID
	AnalyzerID core.AnalyzerID
	Status     core.Status
}

// PanelContextMsg supplies the active run identity and lifecycle state.
type PanelContextMsg struct{ Context PanelContext }

// FindingsPageMsg carries one bounded application-owned finding page.
type FindingsPageMsg struct {
	Context   PanelContext
	RequestID uint64
	Cursor    string
	Findings  []core.Finding
	HasMore   bool
}

// FindingDetailMsg carries one selected, bounded finding read model.
type FindingDetailMsg struct {
	Context   PanelContext
	RequestID uint64
	Finding   core.Finding
}

// LogPageMsg carries one bounded page from an application-owned log reader.
type LogPageMsg struct {
	Context   PanelContext
	RequestID uint64
	Cursor    string
	Lines     []string
	HasMore   bool
}

// PageDirection identifies the bounded direction of a page request.
type PageDirection uint8

const (
	PageForward PageDirection = iota + 1
	PageBackward
)

// FindingsPageRequestMsg asks the application layer for one finding page.
type FindingsPageRequestMsg struct {
	Context   PanelContext
	RequestID uint64
	Cursor    string
	Limit     int
	Direction PageDirection
}

// FindingDetailRequestMsg asks the application layer for a selected finding.
type FindingDetailRequestMsg struct {
	Context   PanelContext
	RequestID uint64
	FindingID core.FindingID
}

// LogPageRequestMsg asks the application layer for one bounded log page.
type LogPageRequestMsg struct {
	Context   PanelContext
	RequestID uint64
	Cursor    string
	Limit     int
	Direction PageDirection
}

// CancelRequestMsg is a presentation intent. The application/engine owns the
// actual cancellation request and decides the resulting lifecycle state.
type CancelRequestMsg struct {
	Context PanelContext
	Reason  string
}

// QuitIntentMsg asks the owning TUI program to exit after a terminal outcome.
type QuitIntentMsg struct{}

// PanelErrorMsg reports a safe application-side panel failure.
type PanelErrorMsg struct {
	Context PanelContext
	Message string
}

type cancelState uint8

const (
	cancelIdle cancelState = iota
	cancelConfirming
	cancelRequested
)

type panelFinding struct {
	finding           core.Finding
	evidenceTruncated bool
}

// PanelKeyMap defines the documented keyboard controls.
type PanelKeyMap struct {
	Next     key.Binding
	Previous key.Binding
	Up       key.Binding
	Down     key.Binding
	PageUp   key.Binding
	PageDown key.Binding
	Home     key.Binding
	End      key.Binding
	Summary  key.Binding
	Help     key.Binding
	Confirm  key.Binding
	Cancel   key.Binding
	Reject   key.Binding
	Quit     key.Binding
	Select   key.Binding
}

// DefaultPanelKeyMap returns the V1 keyboard map with text help labels.
func DefaultPanelKeyMap() PanelKeyMap {
	return PanelKeyMap{
		Next:     key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next panel")),
		Previous: key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "previous panel")),
		Up:       key.NewBinding(key.WithKeys("up", "k"), key.WithHelp("↑/k", "up")),
		Down:     key.NewBinding(key.WithKeys("down", "j"), key.WithHelp("↓/j", "down")),
		PageUp:   key.NewBinding(key.WithKeys("pgup"), key.WithHelp("pgup", "page up")),
		PageDown: key.NewBinding(key.WithKeys("pgdown"), key.WithHelp("pgdn", "page down")),
		Home:     key.NewBinding(key.WithKeys("home"), key.WithHelp("home", "first")),
		End:      key.NewBinding(key.WithKeys("end"), key.WithHelp("end", "last")),
		Summary:  key.NewBinding(key.WithKeys("s"), key.WithHelp("s", "summary")),
		Help:     key.NewBinding(key.WithKeys("?"), key.WithHelp("?", "help")),
		Confirm:  key.NewBinding(key.WithKeys("y", "enter"), key.WithHelp("y/enter", "confirm")),
		Cancel:   key.NewBinding(key.WithKeys("c"), key.WithHelp("c", "cancel")),
		Reject:   key.NewBinding(key.WithKeys("n", "esc"), key.WithHelp("n/esc", "close")),
		Quit:     key.NewBinding(key.WithKeys("q"), key.WithHelp("q", "quit")),
		Select:   key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "open")),
	}
}

func (keys PanelKeyMap) ShortHelp() []key.Binding {
	return []key.Binding{keys.Next, keys.Up, keys.Down, keys.Help, keys.Cancel, keys.Quit}
}

func (keys PanelKeyMap) FullHelp() [][]key.Binding {
	return [][]key.Binding{
		{keys.Next, keys.Previous, keys.Up, keys.Down},
		{keys.PageUp, keys.PageDown, keys.Home, keys.End},
		{keys.Summary, keys.Help, keys.Select, keys.Confirm},
		{keys.Reject, keys.Cancel, keys.Quit},
	}
}

// PanelModel is the bounded secondary-panel projection. It never performs I/O.
type PanelModel struct {
	config PanelConfig
	keys   PanelKeyMap

	focus  PanelID
	width  int
	height int

	context    PanelContext
	contextSet bool
	status     core.Status
	terminal   bool

	findings          []panelFinding
	findingsCursor    string
	findingsHistory   []string
	findingsHasMore   bool
	findingsRequestID uint64
	selectedFinding   int
	detail            *panelFinding
	detailRequestID   uint64

	logs         []string
	logTruncated bool
	logCursor    string
	logHistory   []string
	logHasMore   bool
	logRequestID uint64
	selectedLog  int

	nextRequestID            uint64
	findingsRequestPending   bool
	findingsPendingDirection PageDirection
	logRequestPending        bool
	logPendingDirection      PageDirection
	cancel                   cancelState
	lastError                string
}

// NewPanelModel constructs an empty, bounded panel projection.
func NewPanelModel(config PanelConfig) (*PanelModel, error) {
	if config == (PanelConfig{}) {
		config = DefaultPanelConfig()
	}
	if err := validatePanelConfig(config); err != nil {
		return nil, err
	}
	return &PanelModel{
		config: config,
		keys:   DefaultPanelKeyMap(),
		focus:  PanelSummary,
		status: core.StatusPending,
	}, nil
}

// Init has no side effects or background work; page requests are explicit.
func (model *PanelModel) Init() tea.Cmd { return nil }

// Update applies one bounded message and may emit a typed application intent.
func (model *PanelModel) Update(message tea.Msg) (tea.Model, tea.Cmd) {
	if model == nil {
		return model, nil
	}
	switch value := message.(type) {
	case tea.KeyMsg:
		return model, model.handleKey(value)
	case tea.WindowSizeMsg:
		model.width = clampDimension(value.Width)
		model.height = clampDimension(value.Height)
		return model, nil
	case PanelContextMsg:
		if err := model.applyContext(value.Context); err != nil {
			model.lastError = "context rejected"
		}
		return model, nil
	case FindingsPageMsg:
		if err := model.applyFindingsPage(value); err != nil {
			model.lastError = "findings page rejected"
		}
		return model, nil
	case FindingDetailMsg:
		if err := model.applyFindingDetail(value); err != nil {
			model.lastError = "finding detail rejected"
		}
		return model, nil
	case LogPageMsg:
		if err := model.applyLogPage(value); err != nil {
			model.lastError = "log page rejected"
		}
		return model, nil
	case PanelErrorMsg:
		if model.matchesContext(value.Context) {
			model.lastError = safePanelText(value.Message, 256)
			if model.cancel == cancelRequested {
				model.cancel = cancelIdle
			}
		}
		return model, nil
	default:
		return model, nil
	}
}

func (model *PanelModel) handleKey(message tea.KeyMsg) tea.Cmd {
	if model.cancel == cancelConfirming {
		switch {
		case key.Matches(message, model.keys.Confirm):
			model.cancel = cancelRequested
			return emitPanelMessage(CancelRequestMsg{Context: model.context, Reason: "keyboard"})
		case key.Matches(message, model.keys.Reject):
			model.cancel = cancelIdle
			return nil
		default:
			return nil
		}
	}
	if key.Matches(message, model.keys.Help) {
		if model.focus == PanelHelp {
			model.focus = PanelSummary
		} else {
			model.focus = PanelHelp
		}
		return nil
	}
	if key.Matches(message, model.keys.Summary) {
		model.focus = PanelSummary
		return nil
	}
	if key.Matches(message, model.keys.Next) {
		model.focus = nextPanel(model.focus)
		return nil
	}
	if key.Matches(message, model.keys.Previous) {
		model.focus = previousPanel(model.focus)
		return nil
	}
	if model.status == core.StatusRunning && (key.Matches(message, model.keys.Cancel) || key.Matches(message, model.keys.Quit)) {
		if model.cancel == cancelIdle {
			model.cancel = cancelConfirming
		}
		return nil
	}
	if model.terminal && key.Matches(message, model.keys.Quit) {
		return emitPanelMessage(QuitIntentMsg{})
	}
	if key.Matches(message, model.keys.Select) && model.focus == PanelFindings {
		if model.selectedFinding >= 0 && model.selectedFinding < len(model.findings) {
			model.focus = PanelDetail
			model.detailRequestID = model.nextRequest()
			return emitPanelMessage(FindingDetailRequestMsg{Context: model.context, RequestID: model.detailRequestID, FindingID: model.findings[model.selectedFinding].finding.ID})
		}
	}
	if key.Matches(message, model.keys.Up) {
		model.moveSelection(-1)
		return nil
	}
	if key.Matches(message, model.keys.Down) {
		model.moveSelection(1)
		return nil
	}
	if key.Matches(message, model.keys.Home) {
		model.setSelection(0)
		return nil
	}
	if key.Matches(message, model.keys.End) {
		model.setSelection(model.selectionLength() - 1)
		return nil
	}
	if key.Matches(message, model.keys.PageDown) {
		model.setSelection(model.selectionLength() - 1)
		return model.requestPage(PageForward)
	}
	if key.Matches(message, model.keys.PageUp) {
		model.setSelection(0)
		return model.requestPage(PageBackward)
	}
	return nil
}

func (model *PanelModel) requestPage(direction PageDirection) tea.Cmd {
	if model.focus == PanelFindings && ((direction == PageForward && model.findingsHasMore) || (direction == PageBackward && len(model.findingsHistory) > 0)) {
		requestID := model.nextRequest()
		model.findingsRequestID = requestID
		model.findingsRequestPending = true
		model.findingsPendingDirection = direction
		cursor := model.findingsCursor
		if direction == PageBackward {
			cursor = model.findingsHistory[len(model.findingsHistory)-1]
		}
		return emitPanelMessage(FindingsPageRequestMsg{Context: model.context, RequestID: requestID, Cursor: cursor, Limit: model.config.FindingsPageSize, Direction: direction})
	}
	if model.focus == PanelLogs && ((direction == PageForward && model.logHasMore) || (direction == PageBackward && len(model.logHistory) > 0)) {
		requestID := model.nextRequest()
		model.logRequestID = requestID
		model.logRequestPending = true
		model.logPendingDirection = direction
		cursor := model.logCursor
		if direction == PageBackward {
			cursor = model.logHistory[len(model.logHistory)-1]
		}
		return emitPanelMessage(LogPageRequestMsg{Context: model.context, RequestID: requestID, Cursor: cursor, Limit: model.config.LogLines, Direction: direction})
	}
	return nil
}

func (model *PanelModel) moveSelection(delta int) {
	if model.selectionLength() == 0 {
		return
	}
	model.setSelection(model.currentSelection() + delta)
}

func (model *PanelModel) setSelection(index int) {
	length := model.selectionLength()
	if length == 0 {
		model.selectedFinding, model.selectedLog = 0, 0
		return
	}
	if index < 0 {
		index = 0
	}
	if index >= length {
		index = length - 1
	}
	if model.focus == PanelLogs {
		model.selectedLog = index
	} else {
		model.selectedFinding = index
	}
}

func (model *PanelModel) currentSelection() int {
	if model.focus == PanelLogs {
		return model.selectedLog
	}
	return model.selectedFinding
}

func (model *PanelModel) selectionLength() int {
	if model.focus == PanelLogs {
		return len(model.logs)
	}
	if model.focus == PanelFindings {
		return len(model.findings)
	}
	return 0
}

func (model *PanelModel) nextRequest() uint64 {
	model.nextRequestID++
	return model.nextRequestID
}

func (model *PanelModel) applyContext(context PanelContext) error {
	if err := model.validateContextTransition(context); err != nil {
		return err
	}
	model.commitContext(context)
	return nil
}

func validatePanelContext(context PanelContext) error {
	if context.SessionID.IsZero() || context.TaskID.IsZero() || context.AnalyzerID.IsZero() {
		return fmt.Errorf("panel context identity is required")
	}
	if !core.IsKnownStatus(context.Status) {
		return fmt.Errorf("panel context status is unknown")
	}
	return nil
}

func (model *PanelModel) matchesContext(context PanelContext) bool {
	return model.contextSet && samePanelIdentity(model.context, context)
}

func samePanelIdentity(left, right PanelContext) bool {
	return left.SessionID == right.SessionID && left.TaskID == right.TaskID && left.AnalyzerID == right.AnalyzerID
}

func (model *PanelModel) applyFindingsPage(message FindingsPageMsg) error {
	if err := model.validateContextTransition(message.Context); err != nil {
		return err
	}
	if err := model.validateFindingsFreshness(message); err != nil {
		return fmt.Errorf("stale or oversized findings page")
	}
	cursor, err := model.validateCursor(message.Cursor)
	if err != nil {
		return err
	}
	findings := make([]panelFinding, 0, len(message.Findings))
	projection := *model
	projection.context = message.Context
	projection.contextSet = true
	for _, finding := range message.Findings {
		projected, err := projection.projectFinding(finding)
		if err != nil {
			return err
		}
		findings = append(findings, projected)
	}
	model.commitContext(message.Context)
	model.findings = findings
	if model.findingsRequestPending && model.findingsPendingDirection == PageForward {
		model.findingsHistory = appendBoundedCursor(model.findingsHistory, model.findingsCursor)
	} else if model.findingsRequestPending && model.findingsPendingDirection == PageBackward && len(model.findingsHistory) > 0 {
		model.findingsHistory = model.findingsHistory[:len(model.findingsHistory)-1]
	}
	model.findingsCursor = cursor
	model.findingsHasMore = message.HasMore
	model.findingsRequestID = message.RequestID
	model.findingsRequestPending = false
	model.findingsPendingDirection = 0
	model.selectedFinding = 0
	model.detail = nil
	return nil
}

func (model *PanelModel) applyFindingDetail(message FindingDetailMsg) error {
	if err := model.validateContextTransition(message.Context); err != nil {
		return err
	}
	if message.RequestID < model.detailRequestID {
		return fmt.Errorf("stale finding detail")
	}
	projection := *model
	projection.context = message.Context
	projection.contextSet = true
	projected, err := projection.projectFinding(message.Finding)
	if err != nil {
		return err
	}
	if model.selectedFinding >= len(model.findings) || model.findings[model.selectedFinding].finding.ID != projected.finding.ID {
		return fmt.Errorf("finding detail does not match the selection")
	}
	model.commitContext(message.Context)
	model.detail = &projected
	model.detailRequestID = message.RequestID
	return nil
}

func (model *PanelModel) applyLogPage(message LogPageMsg) error {
	if err := model.validateContextTransition(message.Context); err != nil {
		return err
	}
	if err := model.validateLogFreshness(message); err != nil {
		return fmt.Errorf("stale or oversized log page")
	}
	cursor, err := model.validateCursor(message.Cursor)
	if err != nil {
		return err
	}
	lines := make([]string, 0, len(message.Lines))
	truncated := false
	bytes := 0
	for _, line := range message.Lines {
		projected := safePanelText(line, model.config.LogLineBytes)
		if projected != line {
			truncated = true
		}
		if bytes+len(projected)+1 > model.config.LogPageBytes {
			truncated = true
			break
		}
		lines = append(lines, projected)
		bytes += len(projected) + 1
	}
	model.commitContext(message.Context)
	model.logs = lines
	if model.logRequestPending && model.logPendingDirection == PageForward {
		model.logHistory = appendBoundedCursor(model.logHistory, model.logCursor)
	} else if model.logRequestPending && model.logPendingDirection == PageBackward && len(model.logHistory) > 0 {
		model.logHistory = model.logHistory[:len(model.logHistory)-1]
	}
	model.logTruncated = truncated
	model.logCursor = cursor
	model.logHasMore = message.HasMore
	model.logRequestID = message.RequestID
	model.logRequestPending = false
	model.logPendingDirection = 0
	model.selectedLog = 0
	return nil
}

func appendBoundedCursor(history []string, cursor string) []string {
	if cursor == "" {
		return history
	}
	history = append(history, cursor)
	if len(history) > maxPanelPageHistory {
		history = history[len(history)-maxPanelPageHistory:]
	}
	return history
}

func (model *PanelModel) validateFindingsFreshness(message FindingsPageMsg) error {
	if len(message.Findings) > model.config.FindingsPageSize || message.RequestID < model.findingsRequestID {
		return fmt.Errorf("stale or oversized findings page")
	}
	if model.findingsRequestPending {
		if message.RequestID != model.findingsRequestID {
			return fmt.Errorf("findings page does not match the pending request")
		}
		return nil
	}
	if message.RequestID == model.findingsRequestID && message.RequestID != 0 && message.Cursor != model.findingsCursor {
		return fmt.Errorf("duplicate findings request has a different cursor")
	}
	return nil
}

func (model *PanelModel) validateLogFreshness(message LogPageMsg) error {
	if len(message.Lines) > model.config.LogLines || message.RequestID < model.logRequestID {
		return fmt.Errorf("stale or oversized log page")
	}
	if model.logRequestPending {
		if message.RequestID != model.logRequestID {
			return fmt.Errorf("log page does not match the pending request")
		}
		return nil
	}
	if message.RequestID == model.logRequestID && message.RequestID != 0 && message.Cursor != model.logCursor {
		return fmt.Errorf("duplicate log request has a different cursor")
	}
	return nil
}

func (model *PanelModel) acceptContext(context PanelContext) error {
	if err := model.validateContextTransition(context); err != nil {
		return err
	}
	model.commitContext(context)
	return nil
}

func (model *PanelModel) validateContextTransition(context PanelContext) error {
	if err := validatePanelContext(context); err != nil {
		return err
	}
	if !model.contextSet {
		return nil
	}
	if !samePanelIdentity(model.context, context) {
		return fmt.Errorf("panel message identity does not match the active run")
	}
	if model.terminal && context.Status != model.status {
		return fmt.Errorf("terminal panel outcome cannot regress or change")
	}
	return nil
}

func (model *PanelModel) commitContext(context PanelContext) {
	model.context = context
	model.contextSet = true
	model.status = context.Status
	model.terminal = isTerminalStatus(context.Status)
	if model.terminal {
		model.cancel = cancelIdle
	}
}

func (model *PanelModel) validateCursor(cursor string) (string, error) {
	if len(cursor) > model.config.CursorBytes || !utf8.ValidString(cursor) {
		return "", fmt.Errorf("panel cursor is invalid or oversized")
	}
	return safePanelText(cursor, model.config.CursorBytes), nil
}

func (model *PanelModel) projectFinding(finding core.Finding) (panelFinding, error) {
	if finding.ID.IsZero() || finding.SessionID != model.context.SessionID || finding.TaskID != model.context.TaskID || finding.AnalyzerID != model.context.AnalyzerID {
		return panelFinding{}, fmt.Errorf("finding identity or required text is invalid")
	}
	if !core.IsKnownConfidence(finding.Confidence) || !core.IsKnownVerificationStatus(finding.VerificationStatus) {
		return panelFinding{}, fmt.Errorf("finding evidence state is invalid")
	}
	if err := validatePanelString(string(finding.ID), 128, true); err != nil {
		return panelFinding{}, err
	}
	if err := validatePanelString(finding.Type, 96, true); err != nil {
		return panelFinding{}, err
	}
	if err := validatePanelString(finding.Summary, 512, true); err != nil {
		return panelFinding{}, err
	}
	if err := validatePanelString(finding.Detail, model.config.DetailBytes, false); err != nil {
		return panelFinding{}, err
	}
	if err := validatePanelString(finding.SuggestedAction, 512, false); err != nil {
		return panelFinding{}, err
	}
	if err := validatePanelString(finding.Location, 256, false); err != nil {
		return panelFinding{}, err
	}
	projected := finding
	projected.ID = core.FindingID(safePanelText(string(finding.ID), 128))
	projected.Type = safePanelText(finding.Type, 96)
	projected.Summary = safePanelText(finding.Summary, 512)
	projected.Detail = safePanelText(finding.Detail, model.config.DetailBytes)
	projected.Severity = core.Severity(safePanelText(string(finding.Severity), 32))
	projected.SuggestedAction = safePanelText(finding.SuggestedAction, 512)
	projected.Location = safePanelText(finding.Location, 256)
	if projected.ID.IsZero() || strings.TrimSpace(projected.Type) == "" || strings.TrimSpace(projected.Summary) == "" {
		return panelFinding{}, fmt.Errorf("finding text is empty after sanitization")
	}
	evidenceLimit := model.config.EvidenceReferences
	evidenceTruncated := len(finding.Evidence) > evidenceLimit
	if evidenceTruncated {
		finding.Evidence = finding.Evidence[:evidenceLimit]
	}
	projected.Evidence = make([]core.EvidenceRef, 0, len(finding.Evidence))
	for _, reference := range finding.Evidence {
		if !core.IsKnownEvidenceKind(reference.Kind) || validatePanelString(reference.Reference, 256, true) != nil || validatePanelString(reference.Method, 128, false) != nil || validatePanelString(reference.Location, 256, false) != nil {
			return panelFinding{}, fmt.Errorf("finding evidence reference is invalid")
		}
		projectedReference := core.EvidenceRef{
			Kind:      reference.Kind,
			Reference: safePanelText(reference.Reference, 256),
			Method:    safePanelText(reference.Method, 128),
			Location:  safePanelText(reference.Location, 256),
		}
		if strings.TrimSpace(projectedReference.Reference) == "" {
			return panelFinding{}, fmt.Errorf("finding evidence reference is empty after sanitization")
		}
		projected.Evidence = append(projected.Evidence, projectedReference)
	}
	detailBytes := len(projected.Detail) + len(projected.SuggestedAction)
	for _, reference := range projected.Evidence {
		detailBytes += len(reference.Reference) + len(reference.Method) + len(reference.Location)
	}
	if detailBytes > model.config.DetailBytes {
		return panelFinding{}, fmt.Errorf("finding detail exceeds the combined byte bound")
	}
	return panelFinding{finding: projected, evidenceTruncated: evidenceTruncated}, nil
}

func validatePanelString(value string, maxBytes int, required bool) error {
	if !utf8.ValidString(value) || len(value) > maxBytes {
		return fmt.Errorf("panel text is invalid or oversized")
	}
	if required && strings.TrimSpace(safePanelText(value, maxBytes)) == "" {
		return fmt.Errorf("panel required text is empty after sanitization")
	}
	return nil
}

// ApplyStatus applies an engine-owned status without making a lifecycle decision.
func (model *PanelModel) ApplyStatus(context PanelContext) error {
	return model.acceptContext(context)
}

// Focus returns the currently focused panel.
func (model *PanelModel) Focus() PanelID {
	if model == nil {
		return ""
	}
	return model.focus
}

// Snapshot returns bounded defensive panel state for tests and later panels.
type PanelSnapshot struct {
	Focus           PanelID
	Status          core.Status
	Findings        []core.Finding
	SelectedFinding int
	Detail          *core.Finding
	Logs            []string
	SelectedLog     int
	HasMoreFindings bool
	HasMoreLogs     bool
	LogTruncated    bool
	CancelPending   bool
	LastError       string
}

func (model *PanelModel) Snapshot() PanelSnapshot {
	if model == nil {
		return PanelSnapshot{}
	}
	findings := make([]core.Finding, 0, len(model.findings))
	for _, finding := range model.findings {
		findings = append(findings, cloneFinding(finding.finding))
	}
	var detail *core.Finding
	if model.detail != nil {
		copy := cloneFinding(model.detail.finding)
		detail = &copy
	}
	return PanelSnapshot{Focus: model.focus, Status: model.status, Findings: findings, SelectedFinding: model.selectedFinding, Detail: detail, Logs: append([]string(nil), model.logs...), SelectedLog: model.selectedLog, HasMoreFindings: model.findingsHasMore, HasMoreLogs: model.logHasMore, LogTruncated: model.logTruncated, CancelPending: model.cancel != cancelIdle, LastError: model.lastError}
}

// View renders the active panel as bounded, labelled text.
func (model *PanelModel) View() string {
	if model == nil {
		return "panels unavailable"
	}
	var builder strings.Builder
	write := func(format string, values ...any) {
		if builder.Len() < maxPanelViewBytes {
			builder.WriteString(fmt.Sprintf(format, values...))
			builder.WriteByte('\n')
		}
	}
	write("focus=%s state=%s", model.focus, model.status)
	switch model.focus {
	case PanelFindings:
		write("findings page=%d more=%t", len(model.findings), model.findingsHasMore)
		for index, finding := range model.findings {
			marker := " "
			if index == model.selectedFinding {
				marker = ">"
			}
			write("%s finding[%d] type=%s confidence=%s verification=%s summary=%s", marker, index, finding.finding.Type, finding.finding.Confidence, finding.finding.VerificationStatus, finding.finding.Summary)
		}
	case PanelDetail:
		if model.detail == nil {
			write("detail=not-loaded")
			break
		}
		finding := model.detail
		write("finding id=%s type=%s confidence=%s severity=%s verification=%s", finding.finding.ID, finding.finding.Type, finding.finding.Confidence, finding.finding.Severity, finding.finding.VerificationStatus)
		write("summary=%s", finding.finding.Summary)
		if finding.finding.Detail != "" {
			write("detail=%s", finding.finding.Detail)
		}
		if finding.finding.SuggestedAction != "" {
			write("suggested_action=%s", finding.finding.SuggestedAction)
		}
		for index, reference := range finding.finding.Evidence {
			write("evidence[%d] kind=%s reference=%s method=%s location=%s", index, reference.Kind, reference.Reference, reference.Method, reference.Location)
		}
		if finding.evidenceTruncated {
			write("evidence=additional references omitted")
		}
	case PanelLogs:
		write("logs lines=%d more=%t", len(model.logs), model.logHasMore)
		for index, line := range model.logs {
			marker := " "
			if index == model.selectedLog {
				marker = ">"
			}
			write("%s log[%d]=%s", marker, index, line)
		}
		if model.logTruncated {
			write("logs=older or oversized lines omitted")
		}
	case PanelHelp:
		write("help")
		write("%s", model.renderHelp())
	default:
		write("summary=return to the primary summary panel")
	}
	if model.cancel == cancelConfirming {
		write("cancel=confirm cancellation? y/enter=yes n/esc=no")
	} else if model.cancel == cancelRequested {
		write("cancel=cancellation requested; awaiting engine outcome")
	}
	if model.lastError != "" {
		write("panel=%s", model.lastError)
	}
	return boundOutput(builder.String(), maxPanelViewBytes)
}

func cloneFinding(finding core.Finding) core.Finding {
	clone := finding
	clone.Evidence = append([]core.EvidenceRef(nil), finding.Evidence...)
	return clone
}

func safePanelText(value string, maxBytes int) string {
	value = panelSensitivePattern.ReplaceAllString(value, "$1=[REDACTED]")
	value = panelURLCredentialPattern.ReplaceAllString(value, "$1[REDACTED]@")
	return safeText(value, maxBytes)
}

func (model *PanelModel) renderHelp() string {
	groups := model.keys.FullHelp()
	parts := make([]string, 0, len(groups)*4)
	for _, group := range groups {
		for _, binding := range group {
			help := binding.Help()
			if help.Key == "" && help.Desc == "" {
				continue
			}
			parts = append(parts, safePanelText(help.Key, 32)+"="+safePanelText(help.Desc, 96))
		}
	}
	return strings.Join(parts, " ")
}

func isTerminalStatus(status core.Status) bool {
	return status == core.StatusCompleted || status == core.StatusPartial || status == core.StatusFailed || status == core.StatusCancelled
}

func nextPanel(panel PanelID) PanelID {
	switch panel {
	case PanelSummary:
		return PanelFindings
	case PanelFindings:
		return PanelDetail
	case PanelDetail:
		return PanelLogs
	case PanelLogs:
		return PanelHelp
	default:
		return PanelSummary
	}
}

func previousPanel(panel PanelID) PanelID {
	switch panel {
	case PanelFindings:
		return PanelSummary
	case PanelDetail:
		return PanelFindings
	case PanelLogs:
		return PanelDetail
	case PanelHelp:
		return PanelLogs
	default:
		return PanelHelp
	}
}

func clampDimension(value int) int {
	if value < 0 {
		return 0
	}
	if value > 1000 {
		return 1000
	}
	return value
}

func emitPanelMessage(message tea.Msg) tea.Cmd {
	return func() tea.Msg { return message }
}

var _ tea.Model = (*PanelModel)(nil)
