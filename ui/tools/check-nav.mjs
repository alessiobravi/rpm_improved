// Every menu item must lead somewhere.
//
// A new screen needs its id in four places: NAV so it is listed, TITLES
// so the router recognises it, INTRO so the page explains itself, and
// NavIcons so it has a picture. Miss TITLES and screenOrDashboard treats
// the id as unknown and silently shows the dashboard instead -- the menu
// item is there, it highlights, it does nothing. Nothing throws, nothing
// is logged, and the panel looks like it ignored the click.
//
// That is exactly how the Users screen shipped unreachable: the screen
// was written, the bundle contained it, the API behind it was tested,
// and clicking the menu went to the dashboard.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const src = join(fileURLToPath(new URL("../src", import.meta.url)));
const main = readFileSync(join(src, "main.tsx"), "utf8");
const icons = readFileSync(join(src, "NavIcons.tsx"), "utf8");

// Each block read by matching its braces, not by slicing between
// declarations: the first version of this check assumed TITLES came
// before NAV in the file, got an empty string, and reported every screen
// in the panel as broken. A check that cannot be wrong about where it is
// looking is worth the extra ten lines.
function block(src, decl) {
  const at = src.indexOf(decl);
  if (at < 0) return "";
  let i = src.indexOf("{", at);
  if (i < 0) return "";
  let depth = 0;
  for (let j = i; j < src.length; j++) {
    if (src[j] === "{") depth++;
    else if (src[j] === "}" && --depth === 0) return src.slice(i, j + 1);
  }
  return "";
}

const navAt = main.indexOf("const NAV = [");
const navEnd = main.indexOf("\n];", navAt);
const navBlock = main.slice(navAt, navEnd < 0 ? main.length : navEnd);
const ids = [...navBlock.matchAll(/\{\s*id:\s*"([a-z-]+)"/g)].map((m) => m[1]);
if (ids.length === 0) {
  console.error("nav: no menu items found; this check is looking at the wrong thing");
  process.exit(1);
}

const titles = block(main, "const TITLES");
const intro = block(main, "const INTRO");
if (!titles || !intro) {
  console.error("nav: TITLES or INTRO not found; this check is looking at the wrong thing");
  process.exit(1);
}

const problems = [];
for (const id of ids) {
  if (!new RegExp(`^\\s*${id}:`, "m").test(titles)) {
    problems.push(`${id}: listed in the menu but absent from TITLES, so clicking it shows the dashboard`);
  }
  if (!new RegExp(`^\\s*${id}:`, "m").test(intro)) {
    problems.push(`${id}: no INTRO, so the screen opens with no explanation of what it is for`);
  }
  if (!new RegExp(`^\\s*${id}:`, "m").test(icons)) {
    problems.push(`${id}: no icon, so the menu shows a gap where every other row has one`);
  }
}

if (problems.length) {
  console.error("nav: menu items that do not lead where they say\n  " + problems.join("\n  "));
  process.exit(1);
}
console.log(`  nav: ${ids.length} menu items, each with a route, an intro and an icon`);
