//go:build linux

package main

import (
	"slices"
	"strings"
	"testing"
)

func TestParseArgs(t *testing.T) {
	c, daemon, err := parseArgs([]string{"leashd"})
	if err != nil || !daemon {
		t.Fatalf("no arguments: daemon=%v, err=%v", daemon, err)
	}
	if !slices.Equal(c.track, []string{"claude"}) || c.host || !c.protect || c.pin != "/sys/fs/bpf/leash" ||
		c.cloud != "" || c.cloudKey != "/etc/leash/key" || !slices.Equal(c.cloudShow, []string{"workspace"}) || len(c.llm) == 0 {
		t.Errorf("defaults: %+v", c)
	}

	c, daemon, err = parseArgs([]string{"leashd", "--track", "claude, codex,", "--scope", "host", "--watch", "/srv/a,/srv/b",
		"--cloud", "c.example:4443", "--protect=false", "--pin", "", "--show", "workspace,vcs", "--raw"})
	if err != nil || !daemon {
		t.Fatalf("flags: daemon=%v, err=%v", daemon, err)
	}
	if !slices.Equal(c.track, []string{"claude", "codex"}) || !c.host || !slices.Equal(c.watch, []string{"/srv/a", "/srv/b"}) ||
		c.cloud != "c.example:4443" || c.protect || c.pin != "" || !slices.Equal(c.show, []string{"workspace", "vcs"}) || !c.raw {
		t.Errorf("flags: %+v", c)
	}

	// The spelling leashd had before: one dash.
	if c, _, err := parseArgs([]string{"leashd", "-cloud", "c:1", "-cloud-key-file", "/k"}); err != nil || c.cloud != "c:1" || c.cloudKey != "/k" {
		t.Errorf("one dash: %+v, %v", c, err)
	}
}

func TestParseArgsEnv(t *testing.T) {
	t.Setenv("LEASH_CLOUD", "env.example:4443")
	t.Setenv("LEASH_CLOUD_KEY_FILE", "/run/secrets/key")
	t.Setenv("LEASH_PROTECT", "false")
	t.Setenv("LEASH_TRACK", "claude,aider")

	c, _, err := parseArgs([]string{"leashd"})
	if err != nil {
		t.Fatal(err)
	}
	if c.cloud != "env.example:4443" || c.cloudKey != "/run/secrets/key" || c.protect || !slices.Equal(c.track, []string{"claude", "aider"}) {
		t.Errorf("from the environment: %+v", c)
	}
	// The command line wins.
	if c, _, _ := parseArgs([]string{"leashd", "--cloud", "flag:1"}); c.cloud != "flag:1" {
		t.Errorf("flag over environment: cloud=%q", c.cloud)
	}
}

func TestParseArgsNoDaemon(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"--version"}, {"unpin", "--help"}} {
		if _, daemon, err := parseArgs(append([]string{"leashd"}, args...)); err != nil || daemon {
			t.Errorf("%v: daemon=%v, err=%v; want nothing left to do", args, daemon, err)
		}
	}
	for want, args := range map[string][]string{
		"not session or host": {"--scope", "nope"},
		"unknown command":     {"bogus"},
		"--pin is empty":      {"unpin", "--pin", ""},
		"not defined":         {"--nope"},
		// unpin takes the directory and nothing of the daemon's.
		"flag provided": {"unpin", "--cloud", "x"},
	} {
		_, daemon, err := parseArgs(append([]string{"leashd"}, args...))
		if err == nil || !strings.Contains(err.Error(), want) || daemon {
			t.Errorf("%v: daemon=%v, err=%v; want an error with %q", args, daemon, err, want)
		}
	}
}

func TestSplitList(t *testing.T) {
	if got := splitList(" a, ,b,"); !slices.Equal(got, []string{"a", "b"}) {
		t.Errorf("got %q", got)
	}
	if got := splitList(""); got != nil {
		t.Errorf("empty: %q", got)
	}
}
