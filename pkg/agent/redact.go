package agent

import (
	"regexp"
	"strings"
)

var sensitiveArgumentPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)((?:--?|/)(?:password|passwd|pwd|pass|p|token|api[-_]?key|secret|client[-_]?secret|private[-_]?key|credential|auth)(?:=|:|\s+))("[^"]*"|'[^']*'|\S+)`),
}

const redacted = "[REDACTED]"

func RedactSensitiveArguments(commandLine string) string {
	result := commandLine
	for _, pattern := range sensitiveArgumentPatterns {
		result = pattern.ReplaceAllString(result, `$1`+redacted)
	}
	return strings.TrimSpace(result)
}
