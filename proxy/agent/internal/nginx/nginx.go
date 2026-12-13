// Package nginx wraps the only three nginx operations the agent needs.
package nginx

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

type Runner struct {
	Bin string // path to the nginx binary
}

func New(bin string) *Runner {
	if bin == "" {
		bin = "nginx"
	}
	return &Runner{Bin: bin}
}

func (r *Runner) run(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, r.Bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	return strings.TrimRight(buf.String(), "\n"), err
}

// Test runs `nginx -t` against a candidate prefix without touching the running
// server. Its combined output is returned verbatim so rpm-core can show the
// operator exactly what nginx said rather than a paraphrase.
func (r *Runner) Test(ctx context.Context, prefix, conf string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// -e is required, not cosmetic. Before nginx parses the config it opens its
	// COMPILED-IN error log path, which is relative to the prefix -- so testing
	// a bundle at /var/lib/rpm/staging/N fails on a missing
	// /var/lib/rpm/staging/N/logs/error.log no matter what error_log the config
	// sets. Redirecting it to stderr keeps the test hermetic.
	return r.run(ctx, "-t", "-e", "/dev/stderr", "-p", prefix, "-c", conf)
}

// Reload signals the running master. prefix and conf must match what nginx was
// started with, otherwise `nginx -s reload` reads a different config to locate
// the pid file and signals nothing.
func (r *Runner) Reload(ctx context.Context, prefix, conf string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{}
	if prefix != "" {
		args = append(args, "-p", prefix)
	}
	if conf != "" {
		args = append(args, "-c", conf)
	}
	// Same prefix-relative default error log trap as Test().
	args = append(args, "-e", "/dev/stderr")
	return r.run(ctx, append(args, "-s", "reload")...)
}

var versionRE = regexp.MustCompile(`nginx/([0-9]+\.[0-9]+\.[0-9]+)`)

func (r *Runner) Version(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, _ := r.run(ctx, "-v")
	if m := versionRE.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return strings.TrimSpace(out)
}

// ModuleMismatch reports whether nginx refused a dynamic module because it was
// built for a different nginx version -- the ADR-007 failure, surfaced as a
// first-class condition instead of an opaque config error.
func ModuleMismatch(output string) bool {
	return strings.Contains(output, "is not binary compatible") ||
		strings.Contains(output, "instead of") && strings.Contains(output, "module")
}

func (r *Runner) Describe(out string, err error) string {
	if err == nil {
		return out
	}
	return fmt.Sprintf("%s\n(exit: %v)", out, err)
}

// Quit asks the running master to finish its connections and exit. It takes
// the same prefix and conf as Reload, for the same reason: nginx reads them to
// find the pid file, so the wrong pair signals nothing.
func (r *Runner) Quit(ctx context.Context, prefix, conf string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{}
	if prefix != "" {
		args = append(args, "-p", prefix)
	}
	if conf != "" {
		args = append(args, "-c", conf)
	}
	args = append(args, "-e", "/dev/stderr")
	return r.run(ctx, append(args, "-s", "quit")...)
}
