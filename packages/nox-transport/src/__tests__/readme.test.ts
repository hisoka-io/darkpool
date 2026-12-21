import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

const file = (path: string) =>
  readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");

it.each(["road/example.ts", "road/wallet.worker.ts"])(
  "the guide shows %s as the browser check runs it",
  (path: string) => {
    const shown = file(path)
      .replace('"../src/index.js"', '"@hisoka/nox-transport"')
      .trim();
    expect(file("README.md")).toContain(shown);
  },
);

it("the guide's content security policy is the one the check serves", () => {
  const [script] = /script-src [^`]*='/.exec(file("README.md"))!;
  expect(file("road/serve.mjs")).toContain(script);
});
