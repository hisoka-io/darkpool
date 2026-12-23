// The two globals the note library reads as it loads; import this before it.
import * as shims from "../../wallets/browser-shims/globals.js";

Object.assign(globalThis, shims);
