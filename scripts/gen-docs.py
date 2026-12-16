#!/usr/bin/env python3
"""Generate the endpoint and environment references from the source.

A hand-written list of 143 endpoints is stale the day after it is
written, and the one in this repository claimed to cover everything
while describing eleven. These two files are derived from the route
table and the config loader, so they are wrong only when the code is.

Run from the repository root:  python3 scripts/gen-docs.py
"""
import re, pathlib, subprocess, datetime

ROOT = pathlib.Path(__file__).resolve().parent.parent
API = ROOT / "core/internal/api"

PUBLIC = ("/unblock", "/status", "/.well-known", "/api/v1/auth/login",
          "/api/v1/auth/oidc", "/api/v1/auth/passkey/login", "/api/v1/auth/state",
          "/api/v1/auth/bootstrap")

def routes():
    out = []
    for f in sorted(API.glob("*.go")):
        src = f.read_text()
        for m in re.finditer(r'HandleFunc\("(GET|POST|PUT|PATCH|DELETE) ([^"]+)", a\.(\w+)\)', src):
            out.append((m.group(2), m.group(1), m.group(3), f.name))
    return sorted(set(out))

def group_of(path):
    p = path.replace("/api/v1/", "").split("/")[0] or "root"
    return p

def env_vars():
    cfg = (ROOT / "core/internal/config/config.go").read_text()
    found = {}
    # Name, and the default where the loader states one.
    for m in re.finditer(r'(?:str|num|dur|envOr)\("(RPM_[A-Z0-9_]+)",\s*([^)]+)\)', cfg):
        found.setdefault(m.group(1), m.group(2).strip())
    for m in re.finditer(r'os\.Getenv\("(RPM_[A-Z0-9_]+)"\)\s*==\s*"(\w+)"', cfg):
        found.setdefault(m.group(1), f'"" (true when "{m.group(2)}")')
    for m in re.finditer(r'os\.Getenv\("(RPM_[A-Z0-9_]+)"\)\s*!=\s*"(\w+)"', cfg):
        found.setdefault(
            m.group(1),
            f'true, unless set to exactly "{m.group(2)}"')
    for m in re.finditer(r'os\.Getenv\("(RPM_[A-Z0-9_]+)"\)', cfg):
        found.setdefault(m.group(1), "—")
    return dict(sorted(found.items()))

def main():
    today = datetime.date.today().isoformat()
    rs = routes()
    by = {}
    for path, method, handler, file in rs:
        by.setdefault(group_of(path), []).append((path, method, handler, file))

    out = [f"""# Endpoint reference

Generated from the route table by `scripts/gen-docs.py` on {today}.
Do not edit by hand: re-run the script instead.

{len(rs)} routes across {len(by)} groups. Everything under `/api/v1`
needs a session that has cleared its second factor, or a bearer token
with the right scope, **except** the handful marked **public** — each
exists to work for somebody who cannot sign in, and each is off unless
switched on.

Narrative, worked examples and the authentication model are in
[API.md](API.md). This file is the index.
"""]
    for g in sorted(by):
        out.append(f"\n## {g}\n")
        out.append("| Method | Path | Handler | |")
        out.append("|---|---|---|---|")
        for path, method, handler, file in sorted(by[g]):
            pub = "**public**" if any(path.startswith(p) for p in PUBLIC) else ""
            out.append(f"| `{method}` | `{path}` | `{handler}` | {pub} |")
    (ROOT / "docs/ENDPOINTS.md").write_text("\n".join(out) + "\n")

    ev = env_vars()
    e = [f"""# Environment reference

Generated from `core/internal/config/config.go` by
`scripts/gen-docs.py` on {today}. Do not edit by hand.

Some of these are now **also settings in the panel**, under Settings:
the status page, ACME (whether it is on, the account e-mail, the
directory URL) and the WAF fail mode. Where a panel setting has been
given a value it wins, and the variable below is the default used until
it is. Setting one of those variables on an installation whose panel
setting is already set will appear to do nothing — change it in the
panel instead.

{len(ev)} variables. A blank default means the feature is off until
the variable is set.

| Variable | Default |
|---|---|"""]
    for k, v in ev.items():
        e.append(f"| `{k}` | `{v}` |")
    (ROOT / "docs/ENVIRONMENT.md").write_text("\n".join(e) + "\n")
    print(f"   docs/ENDPOINTS.md: {len(rs)} routes")
    print(f"   docs/ENVIRONMENT.md: {len(ev)} variables")

main()
