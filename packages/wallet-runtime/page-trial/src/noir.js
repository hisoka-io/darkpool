import initACVM from "@noir-lang/acvm_js/web/acvm_js.js";
import acvmUrl from "@noir-lang/acvm_js/web/acvm_js_bg.wasm?url";
import initNoirC from "@noir-lang/noirc_abi/web/noirc_abi_wasm.js";
import noircUrl from "@noir-lang/noirc_abi/web/noirc_abi_wasm_bg.wasm?url";

/** What `BrowserProver` takes as `noirWasm`. */
export const noirWasm = () =>
  Promise.all([
    initACVM({ module_or_path: acvmUrl }),
    initNoirC({ module_or_path: noircUrl }),
  ]);
