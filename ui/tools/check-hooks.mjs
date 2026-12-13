// Catch a hook placed after an early return.
//
// React counts hooks per render. A component that returns early while
// loading and then calls a hook below that point runs a different
// number of hooks on each path; React throws "Rendered fewer hooks
// than expected", the tree unmounts, and the user gets a blank page
// with no clue what happened.
//
// This slipped through three times in one day — Alerts, CardList and
// Hosts — each from adding a hook to a component without noticing the
// guard above it. tsc cannot see it and neither can a glance at the
// diff. The build runs this so the fourth time fails here instead.
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const HOOK = /\buse[A-Z]\w*\s*\(/;
// Both component forms, plus anything else at column 0 that ends one.
const FN = /^(?:export\s+)?(?:function\s+([A-Z]\w*)\s*[(<]|const\s+([A-Z]\w*)\s*(?::[^=]+)?=\s*(?:function|\(|[A-Za-z_$]+\s*=>))/;
const TOP = /^(?:export\s+)?(?:async\s+)?(?:function|const|let|class|type|interface)\s/;
const RET = /^(\s+)(?:if\s*\(.*\)\s*)?return\b/;
const BLOCK = /^\s*(?:\}\s*else\b|if\s*\(|else\b|switch\s*\()[^]*\{\s*$/;

const dir = fileURLToPath(new URL("../src/", import.meta.url));
let bad = 0;

for (const file of readdirSync(dir).filter((f) => f.endsWith(".tsx")).sort()) {
  const lines = readFileSync(join(dir, file), "utf8").split("\n");
  const starts = [], tops = [];
  lines.forEach((l, i) => { if (FN.test(l)) starts.push(i); if (TOP.test(l)) tops.push(i); });

  for (const a of starts) {
    const m = FN.exec(lines[a]);
    const name = m[1] ?? m[2];
    const body = lines[a].length - lines[a].trimStart().length + 2;
    const next = tops.find((t) => t > a);
    const end = next ?? lines.length;
    let guard = null;

    for (let i = a + 1; i < end; i++) {
      const l = lines[i];
      if (!l.trim() || /^\s*(\/\/|\*|\/\*)/.test(l)) continue;
      const ind = l.length - l.trimStart().length;
      if (ind !== body) continue;
      // A return at the component's own statement level ends a render
      // path; one nested deeper belongs to a callback.
      if (RET.test(l)) { guard ??= i; continue; }
      // ...and so does one inside a plain block at that level. This
      // is how Search got through: `if (!open) { return <button/> }`
      // put the return two columns in, where the check above never
      // looked, and opening the box then mounted two hooks the closed
      // icon had not. Only if/else/switch count — a callback opens
      // with something else, and its returns are its own.
      if (BLOCK.test(l)) {
        for (let j = i + 1; j < end; j++) {
          const b = lines[j];
          if (!b.trim()) continue;
          const bi = b.length - b.trimStart().length;
          if (bi <= body) break;                 // the block closed
          if (bi === body + 2 && /^\s*return\b/.test(b)) { guard ??= j; break; }
        }
        continue;
      }
      if (guard !== null && HOOK.test(l)) {
        console.error(`  ${file}:${i + 1}  in <${name}>  ${l.trim().slice(0, 56)}`);
        console.error(`      an earlier render path returns at line ${guard + 1}`);
        bad++;
        break;
      }
    }
  }
}

if (bad) {
  console.error(`\n  ${bad} hook(s) after an early return — React will blank the page.`);
  process.exit(1);
}
console.log("  hooks: every component calls the same ones on every path");
