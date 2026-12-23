import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { onWebKit } from "../worker.js";

const SAFARI = "AppleWebKit/605.1.15 (KHTML, like Gecko)";

it.each([
  [
    `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) ${SAFARI} Version/26.6 Safari/605.1.15`,
    true,
  ],
  [
    `Mozilla/5.0 (iPhone; CPU iPhone OS 26_6 like Mac OS X) ${SAFARI} CriOS/149.0.0.0 Mobile/15E148 Safari/604.1`,
    true,
  ],
  [
    `Mozilla/5.0 (iPhone; CPU iPhone OS 26_6 like Mac OS X) ${SAFARI} FxiOS/155.0 Mobile/15E148 Safari/605.1.15`,
    true,
  ],
  [
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36",
    false,
  ],
  [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36 Edg/149.0.0.0",
    false,
  ],
  [
    "Mozilla/5.0 (X11; Linux x86_64; rv:155.0) Gecko/20100101 Firefox/155.0",
    false,
  ],
])("%s runs on Safari's engine: %s", (userAgent: string, webkit: boolean) => {
  expect(onWebKit(userAgent)).toBe(webkit);
});

it("the policy for Safari's frame names the script in it", () => {
  const file = (path: string) =>
    readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");
  const [, script] = /<script>([^]*)<\/script>/.exec(
    file("frame/mixnet-frame.html"),
  )!;
  const hash = createHash("sha256").update(script!).digest("base64");
  for (const path of ["README.md", "road/serve.mjs"])
    expect(file(path)).toContain(`'sha256-${hash}'`);
});
