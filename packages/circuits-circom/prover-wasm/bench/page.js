// Runs the prover worker and hands its answers to the driver.
"use strict";

const worker = new Worker("worker.js", { type: "module" });
const waiting = new Map();
let sent = 0;
worker.onmessage = ({ data }) => {
  const { resolve, reject } = waiting.get(data.id);
  waiting.delete(data.id);
  if ("error" in data) reject(new Error(data.error));
  else resolve(data.answer);
};
worker.onerror = (event) => {
  for (const { reject } of waiting.values())
    reject(new Error(`prover worker: ${event.message}`));
};

function call(command, options) {
  const id = ++sent;
  return new Promise((resolve, reject) => {
    waiting.set(id, { resolve, reject });
    worker.postMessage({ id, command, options });
  });
}
