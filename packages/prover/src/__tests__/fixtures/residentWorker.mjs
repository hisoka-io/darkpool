import { writeFileSync } from "node:fs";

const [dir, mode, command, , r1cs, , pk, , vk] = process.argv.slice(2);

if (command === "verify") {
  writeFileSync(
    dir + "/verification.json",
    JSON.stringify({
      pid: process.pid,
      proofFile: process.argv.at(-1),
    }),
  );
  if (mode === "verify-reject") {
    console.log(JSON.stringify({ command: "verify", accepted: false }));
    process.exitCode = 1;
  } else {
    // Bound a failing test if the SDK stops cancelling the verifier.
    process.exitCode = 2;
    setTimeout(() => {}, 10_000);
  }
} else {
  console.log(
    JSON.stringify({
      type: "ready",
      version: 1,
      circuit: "transfer",
      public_words: 26,
      max_requests: 16,
      r1cs_sha256: r1cs,
      pk_sha256: pk,
      vk_sha256: vk,
    }),
  );
  // Consume a whole synthetic witness before simulating a stalled proof or error.
  let pending = Buffer.alloc(0);
  for await (const chunk of process.stdin) {
    pending = Buffer.concat([pending, chunk]);
    while (pending.length >= 4) {
      const end = 4 + pending.readUInt32LE();
      if (pending.length < end) break;
      pending = pending.subarray(end);
      writeFileSync(dir + "/proving", "");
      if (mode !== "prove-wait") {
        console.log(
          JSON.stringify({ type: mode === "fatal" ? "fatal" : "error" }),
        );
      }
    }
  }
}
