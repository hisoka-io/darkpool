// Import this first in a page: the note code reads `Buffer` and `process` as globals while its modules load.
import { Buffer, process } from "../../../wallets/browser-shims/globals.js";
globalThis.Buffer ??= Buffer;
globalThis.process ??= process;
