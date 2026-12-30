#!/usr/bin/env node
// Style-drift gate.
//
// The stylesheet is copied from the Design repository, so two things can quietly
// go wrong: the copy goes stale, or someone writes a colour into a Go template
// because it was faster than opening the token file. Both are invisible in
// review and obvious in a screenshot six months later, so both fail here.
//
// Usage: node scripts/check-style-drift.mjs

import { readdirSync, readFileSync, statSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { join, relative } from "node:path";

const root = new URL("..", import.meta.url).pathname;

const HEX = /#[0-9a-fA-F]{3,8}\b/;
const RGB = /\brgba?\(/;
// Inline style with a colour, but not layout: `style="max-width:28rem"` is fine,
// `style="color:#fff"` is the thing this gate exists for.
const INLINE_COLOR = /style="[^"]*(?:color|background|border)[^"]*"/i;

const SKIP = [/^internal\/app\/static\/app\.css$/, /^\.git\//, /^vendor\//];

function walk(dir, out = []) {
  for (const entry of readdirSync(dir)) {
    if (entry === ".git" || entry === "vendor" || entry === "node_modules") continue;
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) walk(full, out);
    else out.push(full);
  }
  return out;
}

const failures = [];

for (const file of walk(root)) {
  const rel = relative(root, file).replaceAll("\\", "/");
  if (!/\.(go|html|tmpl|css)$/.test(rel) || SKIP.some((re) => re.test(rel))) continue;
  const lines = readFileSync(file, "utf8").split("\n");
  lines.forEach((line, i) => {
    // A test that asserts "no colour syntax here" has to name the syntax. The
    // marker is deliberately explicit and per-line: a file-wide escape would
    // let the next hard-coded colour hide behind it.
    if (line.includes("design-gate: allow")) return;
    const where = `${rel}:${i + 1}`;
    if (HEX.test(line)) failures.push(`${where}  hex literal   ${line.trim()}`);
    if (RGB.test(line)) failures.push(`${where}  rgb()         ${line.trim()}`);
    if (INLINE_COLOR.test(line)) failures.push(`${where}  inline colour ${line.trim()}`);
  });
}

try {
  const pinned = readFileSync(join(root, "DESIGN_PIN"), "utf8").trim().split(/\s+/)[0];
  const actual = execFileSync("sha256sum", [join(root, "internal/app/static/app.css")], {
    encoding: "utf8",
  })
    .trim()
    .split(/\s+/)[0];
  if (pinned !== actual) {
    failures.push(
      `DESIGN_PIN mismatch: pinned ${pinned.slice(0, 12)}…, copied stylesheet is ${actual.slice(0, 12)}… ` +
        "— re-copy dist/app.css from Design and update the pin in the same commit",
    );
  }
} catch (err) {
  failures.push(`DESIGN_PIN could not be verified: ${err.message}`);
}

if (failures.length) {
  console.error(`style drift: ${failures.length} problem(s)\n`);
  for (const f of failures) console.error(`  ${f}`);
  console.error(
    "\nColour lives in Design/tokens/tokens.css. Use the classes from dist/app.css.",
  );
  process.exit(1);
}

console.log("style drift: none — classes only, DESIGN_PIN matches");
