package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/alessiobravi/rpm_improved/core/internal/nginxconf"
	"github.com/alessiobravi/rpm_improved/core/internal/nodeclient"
)

// ValidateSnippet checks a custom nginx snippet by rendering a throwaway
// config around it and asking a real proxy to test it.
//
// Static checks cannot do this job. nginx's grammar is context-sensitive --
// a directive legal in `server` is a syntax error in `location` -- and the
// available directives depend on which modules this build loaded. The only
// authority on whether a snippet is valid is the nginx that will run it.
//
// This is why it goes to a node rather than being parsed here: a validator
// that disagrees with the thing it validates is worse than none, because it
// rejects working configuration and passes broken configuration.
func (s *Service) ValidateSnippet(ctx context.Context, tenant int64, scope, body string) error {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}

	// The same static checks the save path applies, so the button and the
	// save can never disagree about what is acceptable.
	if err := nginxconf.CheckSnippet(body); err != nil {
		return err
	}

	nodes, err := s.Store.Nodes(ctx, tenant)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		cl := nodeclient.New(n.AgentURL)
		res, err := cl.TestSnippet(ctx, scope, body)
		if err != nil {
			// Could not reach the node. Say so plainly rather than claiming
			// the snippet is fine: an unchecked snippet and a valid one are
			// not the same thing.
			return fmt.Errorf("could not check this against %s: %w", n.Name, err)
		}
		if !res.OK {
			return fmt.Errorf("nginx rejected this:\n%s", strings.TrimSpace(res.Output))
		}
		return nil // one authoritative answer is enough
	}
	return errors.New("no proxy is available to check this against, so it has not been validated")
}
