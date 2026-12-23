import { parseProverManifest } from "@hisoka/prover/browser";

/** What `BrowserProver` takes of this page: the prover's files as check.mjs serves them, and their manifest as the build
 *  put it into the page (`__PROVER_MANIFEST__`, howl.vite.js). */
export const proverSite = () => ({
  files: `${location.origin}/prover`,
  manifest: parseProverManifest(__PROVER_MANIFEST__),
});
