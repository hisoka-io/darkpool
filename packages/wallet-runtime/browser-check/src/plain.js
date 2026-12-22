// What a page imports, with no shims before it: globals.js belongs to the worker.
import { FakeWallet } from "@hisoka/wallet-runtime/fake";
import { isPhrase, newPhrase, savedPhrase } from "@hisoka/wallet-runtime/page";

window.result = (async () => ({
  shims: "Buffer" in globalThis,
  kept: await savedPhrase(),
  phrase: isPhrase(newPhrase()),
  tokens: new FakeWallet().tokens.map((t) => t.symbol),
}))();
