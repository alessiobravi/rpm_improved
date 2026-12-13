package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// Server-sent events, so a screen left open shows what is happening without
// being reloaded.
//
// SSE rather than websockets: the traffic is one-directional, it survives
// proxies that only understand HTTP, and a browser reconnects on its own.
// A websocket would add a second protocol to operate for no gain here.
//
// Deliberately NOT a firehose of attacks. A busy site produces thousands a
// minute and no screen can use them; what a person watching actually needs
// to know is "something changed, go and look". So this carries small
// notices and the screen decides whether to refetch.
type hub struct {
	mu      sync.Mutex
	clients map[chan string]struct{}
}

func newHub() *hub { return &hub{clients: map[chan string]struct{}{}} }

func (h *hub) add() chan string {
	// Buffered: a slow reader must not block the publisher. When the buffer
	// fills the notice is dropped rather than queued, because a backlog of
	// "something changed" notices is just one notice.
	ch := make(chan string, 8)
	h.mu.Lock()
	h.clients[ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *hub) remove(ch chan string) {
	h.mu.Lock()
	delete(h.clients, ch)
	h.mu.Unlock()
	close(ch)
}

// Publish sends a notice to every open screen. Never blocks.
func (h *hub) Publish(kind string, payload any) {
	b, err := json.Marshal(map[string]any{
		"kind": kind, "payload": payload,
		"at": time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return
	}
	msg := string(b)
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.clients {
		select {
		case ch <- msg:
		default: // full; drop. See above.
		}
	}
}

func (a *API) streamRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/stream", a.stream)
}

func (a *API) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, http.StatusInternalServerError, fmt.Errorf("this server cannot stream"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")
	// Without this an intermediate proxy may buffer the stream and deliver
	// an hour of notices at once, which looks exactly like the feature not
	// working.
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch := a.Hub.add()
	defer a.Hub.remove(ch)

	fmt.Fprintf(w, "retry: 5000\n\n")
	fl.Flush()

	// A comment every 25 seconds. Idle connections are dropped by proxies
	// and by some mobile networks at 30 to 60 seconds, and a stream that
	// dies silently is worse than one that was never offered.
	tick := time.NewTicker(25 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", msg)
			fl.Flush()
		case <-tick.C:
			fmt.Fprint(w, ": keepalive\n\n")
			fl.Flush()
		}
	}
}
