package export

import (
	"slices"
	"testing"
)

func TestRedactArgs(t *testing.T) {
	tests := []struct {
		in, want []string
	}{
		{
			[]string{"curl", "-H", "Authorization: Bearer abc.def", "https://api.example.com"},
			[]string{"curl", "-H", "Authorization: Bearer <redacted>", "https://api.example.com"},
		},
		{
			[]string{"curl", "-H", "x-api-key: sk-ant-api03-AAAAAAAAAAAAAAAAAAAA"},
			[]string{"curl", "-H", "x-api-key: <redacted>"},
		},
		{
			[]string{"bash", "-c", "export OPENAI_API_KEY=abc123 && GH_TOKEN='x y' gh pr list"},
			[]string{"bash", "-c", "export OPENAI_API_KEY=<redacted> && GH_TOKEN=<redacted> gh pr list"},
		},
		{
			[]string{"tool", "--api-key", "abc", "--token=xyz", "--verbose"},
			[]string{"tool", "--api-key", "<redacted>", "--token=<redacted>", "--verbose"},
		},
		{
			[]string{"sh", "-c", "mysql --password secret -u root"},
			[]string{"sh", "-c", "mysql --password <redacted> -u root"},
		},
		{
			[]string{"git", "clone", "https://user:hunter2@github.com/x/y"},
			[]string{"git", "clone", "https://user:<redacted>@github.com/x/y"},
		},
		{
			[]string{"echo", "ghp_abcdefghijklmnopqrstuvwxyz0123", "AKIAABCDEFGHIJKLMNOP"},
			[]string{"echo", "<redacted>", "<redacted>"},
		},
		// Nothing to hide.
		{
			[]string{"mkdir", "-p", "notes", "--token-file", "-v"},
			[]string{"mkdir", "-p", "notes", "--token-file", "-v"},
		},
		{
			[]string{"git", "-c", "core.askPass=", "status", "--porcelain"},
			[]string{"git", "-c", "core.askPass=", "status", "--porcelain"},
		},
	}
	for _, tt := range tests {
		if got := redactArgs(tt.in); !slices.Equal(got, tt.want) {
			t.Errorf("redactArgs(%q)\n got %q\nwant %q", tt.in, got, tt.want)
		}
	}
}
