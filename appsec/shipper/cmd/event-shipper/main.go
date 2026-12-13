// event-shipper forwards open-appsec attack events to the control plane.
//
// Why this exists: open-appsec's own `syslog-service` policy key renders
// without complaint and then sends nothing -- the same silent acceptance
// ADR-010 records for the policy schema. This image is one we build, so
// shipping the events is ours to do.
//
// Why it tails FILES rather than wrapping stdout: the agent writes events to
// /var/log/nano_agent/cp-nano-http-transaction-handler.log{1,2} and a helper
// script tails those into the container log by a path that does not pass
// through a parent process's pipe. Wrapping the command therefore saw the
// startup chatter and none of the events -- 28 lines, 0 attacks. Reading the
// files is deterministic and does not depend on how the agent plumbs stdout.
//
// It runs the agent as a child so the container's lifecycle is unchanged: if
// the agent exits, so does this.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"
)

const logDir = "/var/log/nano_agent"

var counters struct {
	lines, attacks, sent, failed, dropped atomic.Int64
}

func main() {
	target := os.Getenv("RPM_EVENTS_TARGET")
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: event-shipper <command> [args...]")
		os.Exit(2)
	}

	cmd := exec.Command(os.Args[1], os.Args[2:]...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "event-shipper:", err)
		os.Exit(1)
	}

	if target == "" {
		// Not an error: the agent must still run. It simply runs without
		// shipping, and says so once.
		fmt.Fprintln(os.Stderr, "event-shipper: RPM_EVENTS_TARGET unset; events are not being forwarded")
	} else {
		out := make(chan []byte, 1024)
		go send(target, out)
		go tailAll(out)
		go func() {
			for range time.Tick(5 * time.Minute) {
				report(target)
			}
		}()
		fmt.Fprintf(os.Stderr, "event-shipper: forwarding attack events to %s\n", target)
	}

	_ = cmd.Wait()
	if ws, ok := cmd.ProcessState.Sys().(syscall.WaitStatus); ok {
		os.Exit(ws.ExitStatus())
	}
}

func report(target string) {
	fmt.Fprintf(os.Stderr,
		"event-shipper: %d lines, %d attacks, %d sent, %d failed, %d dropped -> %s\n",
		counters.lines.Load(), counters.attacks.Load(), counters.sent.Load(),
		counters.failed.Load(), counters.dropped.Load(), target)
}

// tailAll follows every transaction-handler log. The agent rotates between
// .log1 and .log2 rather than renaming, so both are followed and each is
// reopened when it is truncated or replaced.
func tailAll(out chan<- []byte) {
	started := map[string]bool{}
	for {
		matches, _ := filepath.Glob(filepath.Join(logDir, "cp-nano-http-transaction-handler.log*"))
		for _, m := range matches {
			if started[m] {
				continue
			}
			started[m] = true
			go tail(m, out)
		}
		time.Sleep(10 * time.Second)
	}
}

func tail(path string, out chan<- []byte) {
	var (
		f      *os.File
		offset int64
		inode  uint64
	)
	defer func() {
		if f != nil {
			f.Close()
		}
	}()
	buf := make([]byte, 0, 256*1024)

	for {
		st, err := os.Stat(path)
		if err != nil {
			time.Sleep(2 * time.Second)
			continue
		}
		sys, _ := st.Sys().(*syscall.Stat_t)
		var ino uint64
		if sys != nil {
			ino = sys.Ino
		}
		// Replaced, or truncated: start again from the beginning of the new
		// file rather than from an offset that no longer means anything.
		if f == nil || ino != inode || st.Size() < offset {
			if f != nil {
				f.Close()
			}
			f, err = os.Open(path)
			if err != nil {
				time.Sleep(2 * time.Second)
				continue
			}
			inode = ino
			// Start at the END on first open. Replaying history on every
			// restart would double-count every attack already recorded.
			if offset == 0 && st.Size() > 0 {
				offset = st.Size()
			} else {
				offset = 0
			}
			if _, err := f.Seek(offset, io.SeekStart); err != nil {
				offset = 0
			}
		}
		if st.Size() == offset {
			time.Sleep(500 * time.Millisecond)
			continue
		}

		chunk := make([]byte, min64(st.Size()-offset, 1<<20))
		n, err := f.Read(chunk)
		if n > 0 {
			offset += int64(n)
			buf = append(buf, chunk[:n]...)
			for {
				i := bytes.IndexByte(buf, '\n')
				if i < 0 {
					break
				}
				line := buf[:i]
				buf = buf[i+1:]
				counters.lines.Add(1)
				if !isAttack(line) {
					continue
				}
				counters.attacks.Add(1)
				cp := make([]byte, len(line))
				copy(cp, line)
				select {
				case out <- cp:
				default:
					// Never block on our own backlog. A lost event is a gap
					// in a chart; a blocked agent is a proxy that stops
					// inspecting.
					counters.dropped.Add(1)
				}
			}
			// A partial line with no newline in sight is a line still being
			// written; keep it, but do not let a corrupt file grow the buffer
			// without bound.
			if len(buf) > 4<<20 {
				buf = buf[:0]
			}
		}
		if err != nil {
			time.Sleep(500 * time.Millisecond)
		}
	}
}

func min64(a, b int64) int64 {
	if a < b {
		return a
	}
	return b
}

// isAttack keeps operational chatter out. The agent reports policy loads and
// heartbeats on the same channel; counting those as attacks would make every
// figure meaningless.
func isAttack(line []byte) bool {
	i := bytes.IndexByte(line, '{')
	if i < 0 {
		return false
	}
	line = line[i:]
	if !bytes.Contains(line, []byte(`"securityAction"`)) {
		return false
	}
	var probe struct {
		EventData struct {
			SecurityAction string `json:"securityAction"`
		} `json:"eventData"`
	}
	if err := json.Unmarshal(line, &probe); err != nil {
		return false
	}
	return probe.EventData.SecurityAction != ""
}

// send owns the socket, re-dialling on failure: the control plane may be
// restarted and a cached address would silently stop working.
func send(target string, in <-chan []byte) {
	var conn net.Conn
	defer func() {
		if conn != nil {
			conn.Close()
		}
	}()
	for line := range in {
		if i := bytes.IndexByte(line, '{'); i > 0 {
			line = line[i:]
		}
		for attempt := 0; attempt < 2; attempt++ {
			if conn == nil {
				c, err := net.DialTimeout("udp", target, 3*time.Second)
				if err != nil {
					counters.failed.Add(1)
					time.Sleep(time.Second)
					break
				}
				conn = c
			}
			if _, err := conn.Write(line); err != nil {
				conn.Close()
				conn = nil
				counters.failed.Add(1)
				continue
			}
			counters.sent.Add(1)
			break
		}
	}
}
