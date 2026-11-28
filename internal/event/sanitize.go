package event

import "regexp"

var sensitivePattern = regexp.MustCompile(`(?i)\b(authorization|cookie|password|passwd|secret|token|api[_-]?key|credential)\b(\s*[:=]\s*)([^;\r\n,]+)`)

// Sanitize returns a defensive, bounded event copy with known sensitive
// key/value patterns redacted and technical causes excluded by the typed
// payload model. It performs no I/O or global-state mutation.
func Sanitize(event Envelope) (Envelope, error) {
	sanitized := event.Clone()
	sanitized.Message = redact(sanitized.Message)
	switch {
	case sanitized.Payload.Warning != nil:
		sanitized.Payload.Warning.Code = redact(sanitized.Payload.Warning.Code)
		sanitized.Payload.Warning.Message = redact(sanitized.Payload.Warning.Message)
	case sanitized.Payload.Error != nil:
		sanitized.Payload.Error.Operation = redact(sanitized.Payload.Error.Operation)
		sanitized.Payload.Error.Message = redact(sanitized.Payload.Error.Message)
	case sanitized.Payload.Lifecycle != nil:
		if sanitized.Payload.Lifecycle.Error != nil {
			sanitized.Payload.Lifecycle.Error.Operation = redact(sanitized.Payload.Lifecycle.Error.Operation)
			sanitized.Payload.Lifecycle.Error.Message = redact(sanitized.Payload.Lifecycle.Error.Message)
		}
		if sanitized.Payload.Lifecycle.Result != nil {
			metrics := make(map[string]int64, len(sanitized.Payload.Lifecycle.Result.Metrics))
			for key, value := range sanitized.Payload.Lifecycle.Result.Metrics {
				metrics[redact(key)] = value
			}
			sanitized.Payload.Lifecycle.Result.Metrics = metrics
			for index := range sanitized.Payload.Lifecycle.Result.Warnings {
				sanitized.Payload.Lifecycle.Result.Warnings[index] = redact(sanitized.Payload.Lifecycle.Result.Warnings[index])
			}
		}
	case sanitized.Payload.Progress != nil:
		sanitized.Payload.Progress.Stage = redact(sanitized.Payload.Progress.Stage)
	case sanitized.Payload.Metric != nil:
		sanitized.Payload.Metric.Key = redact(sanitized.Payload.Metric.Key)
		sanitized.Payload.Metric.Unit = redact(sanitized.Payload.Metric.Unit)
	case sanitized.Payload.Heartbeat != nil:
		sanitized.Payload.Heartbeat.Stage = redact(sanitized.Payload.Heartbeat.Stage)
	case sanitized.Payload.Finding != nil:
		sanitized.Payload.Finding.Type = redact(sanitized.Payload.Finding.Type)
		sanitized.Payload.Finding.Summary = redact(sanitized.Payload.Finding.Summary)
		sanitized.Payload.Finding.Detail = redact(sanitized.Payload.Finding.Detail)
		sanitized.Payload.Finding.SuggestedAction = redact(sanitized.Payload.Finding.SuggestedAction)
		sanitized.Payload.Finding.Location = redact(sanitized.Payload.Finding.Location)
		for index := range sanitized.Payload.Finding.Evidence {
			sanitized.Payload.Finding.Evidence[index].Reference = redact(sanitized.Payload.Finding.Evidence[index].Reference)
			sanitized.Payload.Finding.Evidence[index].Method = redact(sanitized.Payload.Finding.Evidence[index].Method)
			sanitized.Payload.Finding.Evidence[index].Location = redact(sanitized.Payload.Finding.Evidence[index].Location)
		}
	case sanitized.Payload.Artifact != nil:
		sanitized.Payload.Artifact.RelativePath = redact(sanitized.Payload.Artifact.RelativePath)
		sanitized.Payload.Artifact.MediaType = redact(sanitized.Payload.Artifact.MediaType)
		sanitized.Payload.Artifact.Classification = redact(sanitized.Payload.Artifact.Classification)
		sanitized.Payload.Artifact.ProducingOperation = redact(sanitized.Payload.Artifact.ProducingOperation)
		sanitized.Payload.Artifact.Relationship = redact(sanitized.Payload.Artifact.Relationship)
	}
	if err := sanitized.Validate(); err != nil {
		return Envelope{}, err
	}
	return sanitized, nil
}

func redact(value string) string {
	if value == "" {
		return value
	}
	return sensitivePattern.ReplaceAllString(value, "$1=[REDACTED]")
}
