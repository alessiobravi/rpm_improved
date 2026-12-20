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

HERE = pathlib.Path(__file__).resolve().parent.parent / "integrations" / "wazuh"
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

    # And every FIELD in the sample must be read by the decoder at all.
    #
    # The check above compares enumerated values -- severity, confidence,
    # event -- and says nothing about a field the sample carries and the
    # decoder never mentions. Adding `node` to the sample and forgetting
    # it in the decoder would have passed, which is the same shape of hole
    # the value check was written to close.
    decoder_text = DECODER.read_text()
    sample_fields = set()
    for line in SAMPLE.read_text().splitlines():
        line = line.strip()
        if line:
            sample_fields |= set(json.loads(line))
    # `product` is matched on, not mapped: it selects our events and is
    # deliberately absent from the document.
    #
    # Matched on a word boundary, not as a substring. `$_rpm.node` occurs
    # inside `$_rpm.node_id`, so a plain `in` test reported the node
    # mapping present after it had been deleted -- this check's first run
    # against a deliberately broken decoder passed, which is the defect it
    # exists to catch, in the check itself.
    unread = sorted(
        f for f in sample_fields
        if f != "product"
        and not re.search(r"\$_rpm\.%s\b" % re.escape(f), decoder_text)
    )
    for f in unread:
        print(
            f"{DECODER.name}: never reads $_rpm.{f}, which {SAMPLE.name} "
            f"carries. The field will be absent from every document and "
            f"nothing will report it.",
            file=sys.stderr,
        )
    if unread:
        return 1

    # A numeric value must not reach a keyword path uncast.
    #
    # The index is strict_allow_templates and each allowed path carries a
    # type. A keyword path fed an integer is DROPPED -- not rejected, not
    # logged. observer.serial_number was written beside observer.name and
    # observer.type, in the same map block; the two string fields landed
    # and the integer one simply did not appear in any document.
    #
    # The field-coverage check above cannot see this: the decoder reads
    # node_id, correctly, and the loss happens after the decoder at the
    # index boundary. Nothing we can run locally observes that boundary,
    # so the types are recorded here instead, from the live mapping on
    # .ds-wazuh-events-v5-security-000001.
    #
    # The shipped decoders cast 126 times for exactly this.
    KEYWORD_PATHS = {
        "observer.name", "observer.type", "observer.serial_number",
        "observer.hostname", "observer.product", "observer.vendor",
        "observer.version", "event.reason", "event.action", "event.dataset",
        "event.module", "event.provider", "event.outcome", "event.kind",
        "event.id", "rule.name", "rule.category", "rule.ruleset",
        "rule.description", "url.domain", "url.path", "user.name",
        "http.request.method",
    }
    numeric_fields = set()
    for line in SAMPLE.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        for k, v in json.loads(line).items():
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                numeric_fields.add(k)

    uncast = []
    for m in re.finditer(r"-\s+([a-z_.]+):\s*(.+)$", decoder_text, re.M):
        path, expr = m.group(1), m.group(2).strip()
        if path not in KEYWORD_PATHS:
            continue
        for f in numeric_fields:
            if not re.search(r"\$_rpm\.%s\b" % re.escape(f), expr):
                continue
            # to_string() around THIS field, not merely present in the line.
            if not re.search(r"to_string\(\s*\$_rpm\.%s\b" % re.escape(f), expr):
                uncast.append((path, f))

    for path, f in uncast:
        print(
            f"{DECODER.name}: {path} is a keyword path and {f} is numeric in "
            f"{SAMPLE.name}, with no to_string(). The value will be DROPPED at "
            f"the index boundary -- no document, no error, and the fields "
            f"written beside it will land, so the block will look like it "
            f"worked.",
            file=sys.stderr,
        )
    if uncast:
        return 1

    # concat() takes no function call, and its literals are single-quoted.
    #
    # Nesting to_string() inside concat() is a PARSE error: the engine
    # rejects the whole decoder and goes on running the previous version,
    # so the deploy reports success and changes nothing. That is worse
    # than the dropped field it was written to fix -- a dropped field
    # loses one value, a rejected decoder loses every subsequent change
    # and says so only in the manager's own log.
    #
    # Of 152 uses across the 512 shipped decoders, none nests a call and
    # all literals are single-quoted. Stage the cast on its own line.
    for m in re.finditer(r"-\s+[a-z_.]+:\s*(concat\(.*)$", decoder_text, re.M):
        expr = m.group(1)
        if re.search(r"\b[a-z_]+\(", expr[len("concat("):]):
            print(
                f"{DECODER.name}: concat() has a function call nested in it: "
                f"{expr.strip()!r}. This is a PARSE error -- the engine "
                f"rejects the decoder and keeps the previous version, so "
                f"every later deploy silently changes nothing. Stage the "
                f"call on its own line and concat the reference.",
                file=sys.stderr,
            )
            return 1
        if '"' in expr:
            print(
                f"{DECODER.name}: concat() uses a double-quoted literal: "
                f"{expr.strip()!r}. The shipped decoders single-quote "
                f"literals throughout.",
                file=sys.stderr,
            )
            return 1

    # ...and the other way round: every branch needs a sample.
    #
    # The check above walks the sample and asks the decoder about each
    # value, so a branch nothing samples is never asked about. The panel
    # branch was added with no sample and this script said "every
    # sampled value has a decoder branch" -- true, and useless. An
    # unexercised branch is the one that ships broken, which is the
    # whole history of this integration.
    branches = set(re.findall(r'\$_rpm\.event\s*==\s*"([a-z]+)"', decoder_text))
    sampled = seen.get("event", set())
    missing = sorted(branches - set(sampled))
    if missing:
        print(
            f"{DECODER.name}: decoder branches with no sample event: "
            f"{', '.join(missing)}. Add one to {SAMPLE.name} so the "
            f"branch is exercised; an unchecked branch is the one that "
            f"ships broken.",
            file=sys.stderr,
        )
        return 1
    print(f"every decoder branch has a sample: {len(branches)} branches")

    total = sum(len(v) for v in seen.values())
    fields = ", ".join(f"{f} ({len(v)})" for f, v in sorted(seen.items()))
    print(f"every sampled value has a decoder branch: {total} across {fields}")
    print(f"every sampled field is read by the decoder: {len(sample_fields)} fields")
    return 0


if __name__ == "__main__":
    sys.exit(main())
