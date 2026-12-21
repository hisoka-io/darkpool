import initACVM from "@noir-lang/acvm_js";
import acvmUrl from "@noir-lang/acvm_js/web/acvm_js_bg.wasm?url";
import initNoirC from "@noir-lang/noirc_abi";
import noircUrl from "@noir-lang/noirc_abi/web/noirc_abi_wasm_bg.wasm?url";

/** The two files the prover's circuit runner needs, served by the page itself. */
export const noirWasm = () =>
  Promise.all([
    initACVM({ module_or_path: acvmUrl }),
    initNoirC({ module_or_path: noircUrl }),
  ]);
