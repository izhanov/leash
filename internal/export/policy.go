package export

import (
	"context"
	"fmt"
	"slices"
	"time"

	leashv1 "github.com/izhanov/leash/api/v1"
	"github.com/izhanov/leash/internal/policy"
)

const policyTimeout = 5 * time.Second

// Policy asks the collector for the host's rules. have is the version from
// the previous answer, empty at first; enforcer says how this host stops a
// denied action; status, if not nil, tells the collector what became of
// the rules here. With the rules unchanged it returns a nil policy.
func (e *Exporter) Policy(ctx context.Context, have, enforcer string, status *policy.Status) (*policy.Policy, error) {
	ctx, cancel := context.WithTimeout(ctx, policyTimeout)
	defer cancel()
	req := &leashv1.PolicyRequest{Host: e.cfg.Host, Have: have, Enforcer: enforcer, Capabilities: policy.Capabilities}
	if status != nil {
		req.Status = &leashv1.PolicyStatus{Version: status.Version}
		for _, r := range status.Rules {
			if r.ID == 0 {
				continue // leash's own: the collector does not know it
			}
			req.Status.Rules = append(req.Status.Rules, &leashv1.RuleStatus{
				Id: r.ID, State: ruleStates[r.State], Missing: r.Missing, Detail: r.Detail,
			})
		}
	}
	resp, err := e.client.GetPolicy(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Unchanged {
		return nil, nil
	}
	p := &policy.Policy{Version: resp.Version}
	for _, r := range resp.Rules {
		p.Rules = append(p.Rules, rule(r))
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return p, nil
}

var ruleStates = map[string]leashv1.RuleState{
	policy.Applied:     leashv1.RuleState_RULE_STATE_APPLIED,
	policy.Waiting:     leashv1.RuleState_RULE_STATE_WAITING,
	policy.Unsupported: leashv1.RuleState_RULE_STATE_UNSUPPORTED,
	policy.Failed:      leashv1.RuleState_RULE_STATE_FAILED,
}

// rule turns a rule of the collector into one to apply, or into one marked
// unsupported if anything in it is beyond this leashd: a rule applied in
// part denies more or less than its author meant.
func rule(r *leashv1.Rule) policy.Rule {
	out := policy.Rule{ID: r.Id, Name: r.Name}
	for _, c := range r.Requires {
		if !slices.Contains(policy.Capabilities, c) {
			out.Unsupported = fmt.Sprintf("needs %q, which this leashd does not have: update it", c)
			return out
		}
	}
	if len(r.GetSubject().GetAgents()) > 0 {
		out.Unsupported = "is for some agents only, which this leashd cannot tell apart yet"
		return out
	}
	switch r.Effect {
	case leashv1.Effect_EFFECT_DENY:
		out.Mode = policy.Enforce
	case leashv1.Effect_EFFECT_AUDIT:
		out.Mode = policy.Audit
	default:
		out.Unsupported = fmt.Sprintf("has an effect this leashd does not know (%d): update it", r.Effect)
		return out
	}
	f := r.GetFile()
	if f == nil {
		out.Unsupported = "is about a kind of resource this leashd does not know: update it"
		return out
	}
	out.Paths = f.Paths
	if f.Read {
		out.Deny = append(out.Deny, "read")
	}
	if f.Write {
		out.Deny = append(out.Deny, "write")
	}
	return out
}
