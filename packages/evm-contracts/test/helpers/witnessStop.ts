import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { CIRCUITS_DIR } from "@hisoka/prover";

/**
 * The circuit constraint a refused witness stopped at, as its source line, or with `caller` the line of the n-th
 * template around it. circom reports template names and line numbers, so a test that names the source line keeps its
 * meaning when lines move.
 */
export function stoppedAt(failure: unknown, caller = 0): string {
  const message = failure instanceof Error ? failure.message : String(failure);
  const at = [...message.matchAll(/Error in template (\w+)_\d+ line: (\d+)/g)][
    caller
  ];
  if (at === undefined)
    throw new Error(`no circuit constraint refused this: ${message}`);
  const [, template, line] = at;
  const root = join(CIRCUITS_DIR, "circuits");
  const sources = readdirSync(root, { recursive: true })
    .map((f) => join(root, String(f)))
    .filter((f) => f.endsWith(".circom"))
    .map((f) => readFileSync(f, "utf8"))
    .filter((s) => new RegExp(`^template ${template}\\(`, "m").test(s));
  if (sources.length !== 1)
    throw new Error(`${sources.length} circuits declare template ${template}`);
  return `${template}: ${sources[0].split("\n")[Number(line) - 1].trim()}`;
}
