# njs modules

These ship into the proxy image. `proxy/Dockerfile` builds with `proxy/`
as its context, so **this is the only copy that reaches a running
nginx**.

There used to be a second set at the repository root. The two were
byte-identical until an edit landed in the wrong one, built cleanly,
deployed, and changed nothing — the shadow copy was never referenced by
anything. If a module needs to live somewhere else as well, reference it
from here rather than copying it.
