//go:build linux

package detect

import (
	"strings"
	"testing"
)

func TestParseBaseURL(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        Endpoint
		ok          bool
	}{
		{"ANTHROPIC_BASE_URL", "https://llm.corp/v1", Endpoint{"llm.corp", 443}, true},
		{"OPENAI_BASE_URL", "https://user:secret@gw.corp:8443/v1", Endpoint{"gw.corp", 8443}, true},
		{"OPENAI_BASE_URL", "http://litellm:4000", Endpoint{"litellm", 4000}, true},
		{"OPENAI_BASE_URL", "http://[fd00::1]:8080/v1", Endpoint{"fd00::1", 8080}, true},
		{"OLLAMA_HOST", "127.0.0.1", Endpoint{"127.0.0.1", 11434}, true},
		{"OLLAMA_HOST", "gpu-box:11500", Endpoint{"gpu-box", 11500}, true},
		{"OLLAMA_HOST", "0.0.0.0", Endpoint{}, false},
		{"OPENAI_BASE_URL", "ftp://x.corp", Endpoint{}, false},
		{"OPENAI_BASE_URL", "https://bad host/", Endpoint{}, false},
		{"OPENAI_BASE_URL", "", Endpoint{}, false},
	} {
		got, ok := parseBaseURL(tc.name, tc.value)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseBaseURL(%s=%q) = %v, %v; want %v, %v", tc.name, tc.value, got, ok, tc.want, tc.ok)
		}
	}
}

func TestEnvEndpoints(t *testing.T) {
	s := NewEnvScanner(strings.Split(DefaultEnvVars, ","), nil, nil, nil)
	env := strings.Join([]string{
		"PATH=/usr/bin",
		"OPENAI_API_KEY=sk-not-read",
		"OPENAI_BASE_URL=https://openrouter.ai/api/v1",
		"CLAUDE_CODE_USE_BEDROCK=1",
		"AWS_DEFAULT_REGION=eu-west-1",
		"AWS_REGION=us-east-1",
	}, "\x00")
	got := s.endpoints([]byte(env))
	want := []envEndpoint{
		{Endpoint{"openrouter.ai", 443}, "OPENAI_BASE_URL"},
		{Endpoint{"bedrock-runtime.us-east-1.amazonaws.com", 443}, "CLAUDE_CODE_USE_BEDROCK"},
	}
	if len(got) != len(want) {
		t.Fatalf("endpoints = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("endpoints[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestRegistryIDsAreStable(t *testing.T) {
	r := NewRegistry([]Endpoint{{"a", 443}, {"b", 443}})
	if id, added := r.Add(Endpoint{"c", 443}, 1000); id != 3 || !added {
		t.Fatalf("Add(c, 1000) = %d, %v", id, added)
	}
	if id, added := r.Add(Endpoint{"a", 443}, 1000); id != 1 || added {
		t.Fatalf("Add(a, 1000) for an endpoint of every user = %d, %v", id, added)
	}
	if id, added := r.Add(Endpoint{"c", 443}, 1001); id != 3 || !added {
		t.Fatalf("Add(c, 1001) = %d, %v", id, added)
	}
	if got := r.All()[2].UIDs; len(got) != 2 || got[0] != 1000 || got[1] != 1001 {
		t.Fatalf("users of c = %v", got)
	}
	if got := r.Name(2); got != "b:443" {
		t.Fatalf("Name(2) = %q", got)
	}
	if got := r.Name(0); got != "" {
		t.Fatalf("Name(0) = %q", got)
	}
}
