/** The client entry a browser bundles: everything here and below it resolves without a Node module. The bundler needs
 *  the aliases and globals of `packages/wallets/browser-shims` (scripts/browser-bundle.mjs shows them). */
export * from "./errors.js";
export * from "./config.js";
export * from "./client.js";
