#!/usr/bin/env python3
"""Every value in sample-events.json must have a decoder branch.

Twice now the Wazuh decoder has shipped with a word it did not map, and
both times the symptom was the same: the field is simply absent from the
document. On Wazuh 5.0 an absent field is indistinguishable from the
decoder never having run, so nothing anywhere reports it -- not the
agent, not the manager, not the indexer. It is found by a person reading
two files side by side, which is how both of them were found.

What went wrong, in order:

  severity    was cast rather than mapped, which would have produced 0
              for every attack and made them all look equally important
  severity    had no branch for "Info", the rating our own health probe
              earns on every request
  confidence  was given the SEVERITY vocabulary, so its top value --
              "Very High", which severity never uses -- had no branch,
              and the engine's most certain detections arrived with no
              confidence while merely High ones carried 7

This checks the one thing that would have caught all three: that every
distinct value in the sample file is named by some check in the decoder.

Deliberately stdlib-only. A YAML parser is not available on every runner
and this does not need one: decoder checks have a fixed shape,
`$_rpm.<field> == "<value>"`, and a regex reads them exactly. The cost
is that it cannot validate the decoder's structure -- but nothing can,
since 5.0 ships no logtest and no Content Manager API, and pretending
otherwise is what this whole integration is written against.
"""

import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent / "integrations" / "wazuh5"
DECODER = HERE / "decoder" / "rpm-improved.yml"
SAMPLE = HERE / "sample-events.json"

# The fields whose values the decoder branches on by name. A value of one
# of these that no check mentions is a field that will be missing from
# the document, silently.
MAPPED_BY_NAME = ("event", "severity", "confidence")

CHECK = re.compile(r'\$_rpm\.([A-Za-z_]+)\s*==\s*"([^"]*)"')


def main() -> int:
    for path in (DECODER, SAMPLE):
        if not path.exists():
            print(f"missing: {path}", file=sys.stderr)
            return 2

    known: dict[str, set[str]] = {}
    for field, value in CHECK.findall(DECODER.read_text()):
        known.setdefault(field, set()).add(value)

    seen: dict[str, set[str]] = {}
    for n, line in enumerate(SAMPLE.read_text().splitlines(), 1):
        line = line.strip()
        if not line:
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError as exc:
            print(f"{SAMPLE.name}:{n}: not JSON: {exc}", file=sys.stderr)
            return 1
        for field in MAPPED_BY_NAME:
            value = event.get(field)
            # "" means the engine had nothing to say, which is not a
            # value to map. A missing key is the same.
            if isinstance(value, str) and value:
                seen.setdefault(field, set()).add(value)

    missing = []
    for field, values in sorted(seen.items()):
        for value in sorted(values):
            if value not in known.get(field, set()):
                missing.append((field, value))

    for field, value in missing:
        print(
            f"{DECODER.name}: nothing maps {field} == {value!r}, which "
            f"{SAMPLE.name} contains. On 5.0 that field will be absent "
            f"from the document and nothing will say so.",
            file=sys.stderr,
        )

    if missing:
        return 1

    total = sum(len(v) for v in seen.values())
    fields = ", ".join(f"{f} ({len(v)})" for f, v in sorted(seen.items()))
    print(f"every sampled value has a decoder branch: {total} across {fields}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
