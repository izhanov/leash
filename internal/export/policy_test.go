package export

import (
	"strings"
	"testing"

	leashv1 "github.com/izhanov/leash/api/v1"
	"github.com/izhanov/leash/internal/policy"
)

// A rule with anything in it this leashd does not know is not applied at
// all: in part it would deny more or less than its author meant.
func TestRule(t *testing.T) {
	file := &leashv1.Rule_File{File: &leashv1.FileAccess{Paths: []string{"/a", "/run/user/*/bus"}, Read: true}}

	got := rule(&leashv1.Rule{Id: 7, Name: "ok", Effect: leashv1.Effect_EFFECT_AUDIT, Requires: []string{"file", "file.glob"}, Resource: file})
	if got.Unsupported != "" || got.ID != 7 || !got.Read() || got.Write() || got.Enforce() || len(got.Paths) != 2 {
		t.Errorf("a rule within reach: %+v", got)
	}
	if (&policy.Policy{Rules: []policy.Rule{got}}).Validate() != nil {
		t.Error("a rule within reach does not validate")
	}

	for want, r := range map[string]*leashv1.Rule{
		`needs "net"`:      {Effect: leashv1.Effect_EFFECT_DENY, Requires: []string{"file", "net"}, Resource: file},
		"some agents only": {Effect: leashv1.Effect_EFFECT_DENY, Subject: &leashv1.Subject{Agents: []string{"claude"}}, Resource: file},
		"an effect":        {Effect: 9, Resource: file},
		"kind of resource": {Effect: leashv1.Effect_EFFECT_DENY},
	} {
		r.Name = want
		got := rule(r)
		if !strings.Contains(got.Unsupported, want) {
			t.Errorf("%s: unsupported %q", want, got.Unsupported)
		}
		if len(got.Paths) != 0 || len(got.Deny) != 0 {
			t.Errorf("%s: something of the rule is left to apply: %+v", want, got)
		}
		// It still has its place in the policy, for the report.
		if err := (&policy.Policy{Rules: []policy.Rule{got}}).Validate(); err != nil {
			t.Errorf("%s: %v", want, err)
		}
	}
}
