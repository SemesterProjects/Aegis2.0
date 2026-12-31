package agent

import "testing"

func TestRedactSensitiveArguments(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"equals", `tool.exe --password=hunter2 --count=3`, `tool.exe --password=[REDACTED] --count=3`},
		{"space", `tool.exe -token "secret value" --name worker`, `tool.exe -token [REDACTED] --name worker`},
		{"api key", `tool.exe --api-key abc123`, `tool.exe --api-key [REDACTED]`},
		{"private key", `tool.exe --private-key=topsecret --mode safe`, `tool.exe --private-key=[REDACTED] --mode safe`},
		{"windows slash colon", `tool.exe /password:secret /mode:safe`, `tool.exe /password:[REDACTED] /mode:safe`},
		{"short password option", `tool.exe -p "secret value"`, `tool.exe -p [REDACTED]`},
		{"nothing sensitive", `tool.exe --config safe.json`, `tool.exe --config safe.json`},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := RedactSensitiveArguments(tt.input); got != tt.want {
				t.Fatalf("RedactSensitiveArguments() = %q, want %q", got, tt.want)
			}
		})
	}
}
