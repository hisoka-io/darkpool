// The transport on a bare page, for scripts that drive it from outside.
import { openTransport } from "../src/index.js";

Object.assign(window, { openTransport });
