# Resident Circom transfer prover

The Node SDK can reuse one checked transfer proving key on Linux or WSL. Use this
for a sequence of transfers with the same trusted circuit manifest. Each session
accepts one proof request at a time. The native executable is the normal
`howl-circom-prover` build with the `resident-transfer` subcommand.

```ts
import { openResidentTransfer, proveTransfer } from "@hisoka/prover";

const session = await openResidentTransfer();
try {
  const first = await proveTransfer(firstTransfer, session);
  const second = await proveTransfer(secondTransfer, session);
} finally {
  await session.close();
}
```

The default idle timeout is 30 seconds. Set a shorter timeout through the third
argument to `openResidentTransfer(proverPath, circuitsDir, idleTimeoutMs)`.
Timeout values are whole milliseconds from 1 to 300,000. An idle deadline or
explicit close releases the worker and its loaded key. Explicit close cancels
an in-flight transfer and waits for the proving and verification subprocesses
to exit. A worker also retires after 16 witness requests, including rejected
witnesses, even if it stays busy. An integrity failure retires it immediately.
Open a new session after retirement, a process failure, or a change to the
selected circuit and keys.

The SDK checks the pinned WASM and verifying key. The worker verifies the
R1CS and key hashes, fully decodes the keys, and compares the embedded
verification key against the separately pinned key before accepting a witness.
It checks the witness and verifies each proof. The SDK compares the proof's
public inputs with the witness and independently verifies against the same
pinned verification key. The existing one-shot API is still the default.

The worker retains the public R1CS and proving key between requests. The SDK
clears the writable WASM witness memory and its serialized witness buffer and
keeps only the public witness prefix for comparison. The worker clears the
serialized witness and decoded field vector it owns, including partial input
on error. It reads unbuffered input to avoid an extra persistent read-ahead
copy. These cleanup steps cover buffers the implementation owns. Runtime,
allocator, kernel, and prover-library internals can hold other copies.
Retirement bounds the number of requests that can share a worker's address
space. It does not scrub residual copies between transfers. Use
trusted local binaries and artifacts, and close sessions promptly on hosts
that process wallet secrets.
