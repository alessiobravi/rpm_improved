/*
 * Live notices.
 *
 * A stream of small "something changed" messages, not a firehose of data.
 * A busy fleet produces thousands of attack events a minute and no screen
 * can use them; what a person watching needs is a nudge to refetch.
 *
 * EventSource reconnects on its own, so there is no retry logic here. The
 * one thing worth owning is the disconnected state, because a stream that
 * dies silently looks exactly like a quiet system.
 */
export type Notice = { kind: string; payload: any; at: string };

type Listener = (n: Notice) => void;

let es: EventSource | null = null;
const listeners = new Set<Listener>();
let connected = false;
const connListeners = new Set<(ok: boolean) => void>();

function setConnected(v: boolean) {
  if (connected === v) return;
  connected = v;
  connListeners.forEach((f) => f(v));
}

function ensure() {
  if (es) return;
  es = new EventSource("/api/v1/stream", { withCredentials: true });
  es.onopen = () => setConnected(true);
  es.onerror = () => setConnected(false);
  es.onmessage = (ev) => {
    try {
      const n = JSON.parse(ev.data) as Notice;
      listeners.forEach((f) => f(n));
    } catch {
      // A malformed notice is not worth breaking the stream over.
    }
  };
}

export function onNotice(f: Listener): () => void {
  listeners.add(f);
  ensure();
  return () => {
    listeners.delete(f);
    if (listeners.size === 0 && es) {
      es.close();
      es = null;
      setConnected(false);
    }
  };
}

export function onConnection(f: (ok: boolean) => void): () => void {
  connListeners.add(f);
  f(connected);
  return () => { connListeners.delete(f); };
}
