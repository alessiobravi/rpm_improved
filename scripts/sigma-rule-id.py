#!/usr/bin/env python3
"""Compute Wazuh 5.0 resource ids, using the manager's own convention.

    uuid5(NAMESPACE_DNS, "<type>/<name>/<version>")

Verified against two resources a real 5.0 manager loaded from this
package, not taken on faith:

    decoder/rpm-improved/0     -> dc866896-9a96-5bc1-9626-340661c44977
    integration/rpm-improved/0 -> 2079be4d-52b2-5bf1-be43-055a261b324d

Both reproduce exactly, so the scheme is the manager's, and anybody can
regenerate every id in this package from the resource names alone.

This replaces an earlier invention of ours:

    uuid5(uuid5(NAMESPACE_URL, "<repo url>"), "<legacy numeric id>")

which was reproducible only by us, and only from a namespace recorded
nowhere. It produced ids the manager could not derive from a name. Every
id in the package changed when this script did; content loaded from the
old scheme must be reloaded.

    python3 scripts/sigma-rule-id.py            # show every id
    python3 scripts/sigma-rule-id.py --write    # rewrite the files
"""
import pathlib
import re
import sys
import uuid

ROOT = pathlib.Path(__file__).resolve().parent.parent
WAZUH = ROOT / "integrations" / "wazuh"


def resource_id(kind: str, name: str, version: str = "0") -> str:
    """The manager's id for <kind>/<name>/<version>."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, "%s/%s/%s" % (kind, name, version)))


def main() -> int:
    write = "--write" in sys.argv
    changed = 0

    targets = []
    for f in sorted((WAZUH / "rules").glob("*.yml")):
        targets.append(("rule", f.stem, f))
    for f in sorted((WAZUH / "decoder").glob("*.yml")):
        targets.append(("decoder", f.stem, f))

    if not targets:
        print("no content found under %s" % WAZUH, file=sys.stderr)
        return 2

    for kind, name, path in targets:
        want = resource_id(kind, name)
        text = path.read_text()
        m = re.search(r"^id:\s*(\S+)\s*$", text, re.M)
        have = m.group(1) if m else None
        state = "ok" if have == want else ("MISSING" if not have else "stale")
        print("  %-9s %-16s %s  %s" % (kind, name, want, state))
        if have != want:
            changed += 1
            if write and m:
                path.write_text(text[:m.start(1)] + want + text[m.end(1):])

    # The integration itself, which the manager needs and the package
    # did not ship until today.
    print("  %-9s %-16s %s" % ("integration", "rpm-improved",
                               resource_id("integration", "rpm-improved")))

    if changed and not write:
        print("\n  %d id(s) differ from the convention; --write to fix" % changed)
        return 1
    if write:
        print("\n  rewrote %d file(s)" % changed)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
