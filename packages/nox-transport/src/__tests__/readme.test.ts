import { readFileSync } from "node:fs";
import { expect, it } from "vitest";

const file = (path: string) =>
  readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");

it("the README shows the example that the browser check runs", () => {
  const example = file("road/example.ts")
    .replace('"../src/index.js"', '"@hisoka/nox-transport"')
    .trim();
  expect(file("README.md")).toContain(example);
});
