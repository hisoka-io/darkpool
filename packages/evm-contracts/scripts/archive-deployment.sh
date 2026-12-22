#!/usr/bin/env bash
# Archive a deployment's complete artifacts for reproducibility
#
# Usage: bash scripts/archive-deployment.sh <deployment-name>
# Example: bash scripts/archive-deployment.sh arbitrumSepolia-2026-03-16T12-00-00-123-9f3a1c2e
# Env: DEPLOYMENTS_DIR  where deploy.ts wrote the record (default deployments/); the archive lands in its archives/.
#
# Archives: deployment JSON, the compliance ceremony transcript (or an older run's secrets file), the circuits' constraint systems and key manifest, verifier sources (generated and stub) and their compiled
#           artifacts, ABIs (incl. the settlement hook interface), the verifier, keystore and adapter identity
#           (identity.json), and version metadata to a local directory, plus the network's
#           SOKA record (<network>-soka-latest.json), Safe record (<network>-safes.json), the Kage
#           module (contracts, ABIs, layout) when the record has one,
#           and, when REGISTER_RESULT points at one, the register-nodes result.
# The circuits and verifiers come from the record itself (circuitHashes and vkHashes, which deploy.ts derives from
# CircuitIds.sol), so the archive covers exactly what was deployed. Refuses unless every constraint system hashes to
# the record's circuitHashes, every verifier source carries the record's vkHashes entry, and every deployed
# verifier's compiled runtime code hashes to the code hash the record took from the chain (contractCodeHashes),
# checked on the working tree and again on the archived copies.
# Pushing to the private backup repo is a manual step; the script prints the commands.

set -euo pipefail

DEPLOYMENT_NAME="${1:?Usage: archive-deployment.sh <deployment-name>}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
CONTRACTS_DIR="$(dirname "$SCRIPT_DIR")"
CIRCUITS_DIR="$(dirname "$CONTRACTS_DIR")/circuits-circom"
KEY_MANIFEST="${CIRCUITS_DIR}/keys/manifest.json"
DEPLOYMENTS_DIR="${DEPLOYMENTS_DIR:-${CONTRACTS_DIR}/deployments}"
ARCHIVE_BASE="${DEPLOYMENTS_DIR}/archives"
ARCHIVE_DIR="${ARCHIVE_BASE}/${DEPLOYMENT_NAME}"
DEPLOYMENT_FILE="${DEPLOYMENTS_DIR}/${DEPLOYMENT_NAME}.json"
NETWORK_NAME="${DEPLOYMENT_NAME%%-*}"
STUB_VERIFIERS=(RevertingVerifier)
ABIS=(DarkPool IPoolGuards IDarkPoolSettlement IDarkPoolPairSettlement IProofVerifier IKeystore Keystore SeededKeystore RevertingVerifier VerifierRegistry KageRegistry KageSettlement IKageRegistry AssetEntryPolicy GroupBoard NoxRegistry NoxRewardPool NoxExecutionSandbox NoxEntryPoint HowlPaymentAdapter BundleExecutor ComplianceRegistry MockERC20 SokaToken TimelockController)

if [ ! -f "${DEPLOYMENT_FILE}" ]; then
  echo "ERROR: deployment record not found: ${DEPLOYMENT_FILE}" >&2
  exit 1
fi
mapfile -t CIRCUITS < <(jq -r '(.circuitHashes // {}) | keys[]' "${DEPLOYMENT_FILE}")
mapfile -t VERIFIERS < <(jq -r '(.vkHashes // {}) | keys[]' "${DEPLOYMENT_FILE}")
if [ "${#CIRCUITS[@]}" -eq 0 ] || [ "${#VERIFIERS[@]}" -eq 0 ]; then
  echo "ERROR: ${DEPLOYMENT_FILE} lists no circuitHashes or vkHashes; it is not a record deploy.ts wrote" >&2
  exit 1
fi
# The record's key for a contract: its name with the first letter lowered (deploy.ts recordKey).
record_key() { echo "$(echo "${1:0:1}" | tr '[:upper:]' '[:lower:]')${1:1}"; }
if [ -e "${ARCHIVE_DIR}" ]; then
  echo "ERROR: archive target already exists: ${ARCHIVE_DIR}" >&2
  exit 1
fi
if [ ! -f "${KEY_MANIFEST}" ]; then
  echo "ERROR: key manifest not found: ${KEY_MANIFEST}" >&2
  exit 1
fi
# The constraint system of a circuit, where the key manifest says its key was made from.
constraint_system() {
  echo "${CIRCUITS_DIR}/$(jq -r --arg c "$1" '.circuits[$c].files.r1cs.path // "missing"' "${KEY_MANIFEST}")"
}
for circuit in "${CIRCUITS[@]}"; do
  src="$(constraint_system "${circuit}")"
  if [ ! -f "${src}" ]; then
    echo "ERROR: required constraint system not found: ${src}; build packages/circuits-circom first" >&2
    exit 1
  fi
done
for verifier in "${VERIFIERS[@]}"; do
  src="${CONTRACTS_DIR}/contracts/verifiers/${verifier}.sol"
  if [ ! -f "${src}" ]; then
    echo "ERROR: required verifier source not found: ${src}" >&2
    exit 1
  fi
done
for verifier in "${STUB_VERIFIERS[@]}"; do
  src="${CONTRACTS_DIR}/contracts/verifiers-stub/${verifier}.sol"
  if [ ! -f "${src}" ]; then
    echo "ERROR: required stub verifier source not found: ${src}" >&2
    exit 1
  fi
done
# The Hardhat artifact a verifier compiles to: every source declares the contract it is named after.
compiled_verifier() {
  if [[ " ${STUB_VERIFIERS[*]} " == *" $1 "* ]]; then
    echo "${CONTRACTS_DIR}/artifacts/contracts/verifiers-stub/$1.sol/$1.json"
  else
    echo "${CONTRACTS_DIR}/artifacts/contracts/verifiers/$1.sol/$1.json"
  fi
}
for verifier in "${VERIFIERS[@]}" "${STUB_VERIFIERS[@]}"; do
  if [ ! -f "$(compiled_verifier "${verifier}")" ]; then
    echo "ERROR: compiled verifier not found: $(compiled_verifier "${verifier}"); run hardhat compile first" >&2
    exit 1
  fi
done
# The record must identify every circuit slot (a live one by address and runtime code hash, a held-shut one as such),
# the keystore and its standby, every library the DarkPool implementation links, and the payment adapter with its
# constructor arguments when it carries the Nox stack; an archive without them cannot show what governs proofs,
# spends, fees or the code the pool delegatecalls.
record_problems=$(jq -r '
  def addr: type == "string" and test("^0x[0-9a-fA-F]{40}$");
  def hash: type == "string" and test("^0x[0-9a-fA-F]{64}$");
  [
    (["darkPool", "verifierRegistry", "keystore", "standbyKeystore"][] as $k
      | select((.contracts[$k] | addr) | not) | "contracts.\($k) missing"),
    (select((.verifierSlots | type) != "array" or (.verifierSlots | length) == 0)
      | "verifierSlots must list the circuit table"),
    ((.verifierSlots // [])[] | select(.heldShut != true)
      | select((.address | addr | not) or (.codeHash | hash | not))
      | "verifierSlots[\(.circuitId)] lacks an address or code hash"),
    ((.verifierSlots // [])[] | select(.heldShut == true and .address != null)
      | "verifierSlots[\(.circuitId)] is held shut but names an address"),
    (["poseidon2", "darkPoolAdmin", "darkPoolModules", "outflowLedger", "complianceKeyVerifier", "revertingVerifier"][] as $k
      | select((.contracts[$k] | addr | not) or (.contractCodeHashes[$k] | hash | not))
      | "contracts.\($k) lacks an address or code hash"),
    (.nox // empty | select((.contracts.howlPaymentAdapter | addr | not)
      or ((.constructorArgs.howlPaymentAdapter | type) != "array"))
      | "the Nox stack lacks its payment adapter or its constructor arguments"),
    (select((.governance.queue.batch.operationId | hash) | not) | "governance.queue lacks its batch"),
    (.kage // empty | select((.registry | addr | not) or (.settlement | addr | not) or (.verifier | addr | not)
      or ((.moduleLayout.maxPast // 0) != 4294967295) or ((.moduleLayout.maxFuture // 0) != 4294967295))
      | "kage section lacks its contracts or its open timestamp bounds")
  ] | .[]' "${DEPLOYMENT_FILE}")
if [ -n "${record_problems}" ]; then
  echo "ERROR: deployment record ${DEPLOYMENT_FILE} is incomplete:" >&2
  echo "${record_problems}" | sed 's/^/  /' >&2
  exit 1
fi
# Prints one line per constraint system or verifier source that is not the build the record names. <circuits dir> is
# "tree" for the circuits package, or a directory of <circuit>.r1cs copies.
build_identity_problems() {
  local circuits_dir="$1" verifiers_dir="$2" circuit verifier actual expected src
  for circuit in "${CIRCUITS[@]}"; do
    if [ "${circuits_dir}" = tree ]; then src="$(constraint_system "${circuit}")"; else src="${circuits_dir}/${circuit}.r1cs"; fi
    actual=$(sha256sum "${src}" | cut -d' ' -f1)
    expected=$(jq -r --arg c "${circuit}" '.circuitHashes[$c] // "missing"' "${DEPLOYMENT_FILE}")
    if [ "${actual}" != "${expected}" ]; then
      echo "${circuit}.r1cs sha256 ${actual}, record circuitHashes.${circuit} ${expected}"
    fi
  done
  for verifier in "${VERIFIERS[@]}"; do
    actual=$(grep -oE 'uint256 constant VK_HASH = 0x[0-9a-fA-F]{64};' "${verifiers_dir}/${verifier}.sol" \
      | grep -oE '0x[0-9a-fA-F]{64}' || true)
    expected=$(jq -r --arg v "${verifier}" '.vkHashes[$v] // "missing"' "${DEPLOYMENT_FILE}")
    if [ -z "${actual}" ] || [ "$(echo "${actual}" | wc -l)" -ne 1 ] || [ "${actual}" != "${expected}" ]; then
      echo "${verifier}.sol VK_HASH ${actual:-missing}, record vkHashes.${verifier} ${expected}"
    fi
  done
}

identity_problems=$(build_identity_problems tree "${CONTRACTS_DIR}/contracts/verifiers")
if [ -n "${identity_problems}" ]; then
  echo "ERROR: the working tree is not the build ${DEPLOYMENT_FILE} records; rebuild the deployed commit first:" >&2
  echo "${identity_problems}" | sed 's/^/  /' >&2
  exit 1
fi

# keccak256 of each named artifact's deployedBytecode, one line per argument in order; "unreadable" for a file that is
# missing or holds no plain bytecode. The verifiers have no immutables or linked libraries, so this is the exact
# runtime code deploy.ts hashed from the chain.
runtime_code_hashes() {
  (cd "${CONTRACTS_DIR}" && node -e '
    const { keccak256 } = require("ethers");
    const fs = require("fs");
    for (const file of process.argv.slice(1)) {
      let hash = "unreadable";
      try {
        const code = JSON.parse(fs.readFileSync(file, "utf8")).deployedBytecode;
        if (typeof code === "string" && /^0x([0-9a-fA-F]{2})+$/.test(code)) hash = keccak256(code);
      } catch (e) {}
      console.log(hash);
    }
  ' "$@")
}

# Prints one line per deployed verifier whose compiled runtime code does not hash to the code hash the record holds
# for it. <compiled dir> is "tree" for the Hardhat artifacts, or a directory of <verifier>.json copies.
verifier_code_problems() {
  local compiled_dir="$1" deployed verifier expected where hash i
  local -a verifiers=() expected_hashes=() sources=() artifacts=() hashes=()
  # Tab-separated with @tsv escaping, so a record value holding spaces stays one field and cannot shift its code
  # hash out of the comparison; an empty value reads as "missing" because read collapses adjacent tabs, and a value
  # that is not a scalar makes jq fail.
  local -a keys=()
  for verifier in "${VERIFIERS[@]}" "${STUB_VERIFIERS[@]}"; do keys+=("${verifier}" "$(record_key "${verifier}")"); done
  if ! deployed=$(jq -r --args '
    . as $r | $ARGS.positional | [range(0; length; 2) as $i | [.[$i], .[$i + 1]]][]
    | [.[0], $r.contractCodeHashes[.[1]], "contractCodeHashes.\(.[1])"]
    | map(if . == null or . == "" then "missing" else . end) | @tsv
  ' "${keys[@]}" <"${DEPLOYMENT_FILE}"); then
    echo "cannot read the deployed verifier code hashes from ${DEPLOYMENT_FILE}"
    return
  fi
  while IFS=$'\t' read -r verifier expected where; do
    if [[ " ${VERIFIERS[*]} ${STUB_VERIFIERS[*]} " != *" ${verifier} "* ]]; then
      echo "${where} names ${verifier}, which is not a verifier this archive knows"
      continue
    fi
    verifiers+=("${verifier}")
    expected_hashes+=("${expected}")
    sources+=("${where}")
    if [ "${compiled_dir}" = tree ]; then
      artifacts+=("$(compiled_verifier "${verifier}")")
    else
      artifacts+=("${compiled_dir}/${verifier}.json")
    fi
  done <<<"${deployed}"
  while read -r hash; do hashes+=("${hash}"); done < <(runtime_code_hashes "${artifacts[@]}")
  for i in "${!verifiers[@]}"; do
    hash="${hashes[$i]:-unreadable}"
    if [ "${hash}" != "${expected_hashes[$i]}" ]; then
      echo "${verifiers[$i]} runtime code keccak256 ${hash}, record ${sources[$i]} ${expected_hashes[$i]}"
    fi
  done
}

code_problems=$(verifier_code_problems tree)
if [ -n "${code_problems}" ]; then
  echo "ERROR: the compiled verifiers are not the code ${DEPLOYMENT_FILE} records as deployed; rebuild the deployed commit first:" >&2
  echo "${code_problems}" | sed 's/^/  /' >&2
  exit 1
fi
for abi in "${ABIS[@]}"; do
  found=$(find "${CONTRACTS_DIR}/artifacts" -name "${abi}.json" -not -name "*.dbg.json" -not -path "*/build-info/*" -print -quit)
  if [ -z "${found}" ]; then
    echo "ERROR: required ABI artifact not found for ${abi}; run hardhat compile first" >&2
    exit 1
  fi
done

echo "Archiving deployment: ${DEPLOYMENT_NAME}"
echo "  Contracts dir: ${CONTRACTS_DIR}"
echo "  Circuits dir:  ${CIRCUITS_DIR}"
echo "  Archive dir:   ${ARCHIVE_DIR}"
echo

mkdir -p "${ARCHIVE_DIR}/circuits" "${ARCHIVE_DIR}/verifiers" "${ARCHIVE_DIR}/abis"
# A run that stops part-way leaves no archive behind that could be mistaken for a complete one.
archive_done=0
trap '[ "${archive_done}" = 1 ] || rm -rf "${ARCHIVE_DIR}"' EXIT

# 1. Copy deployment JSON + secrets
echo "[1/7] Copying deployment records..."
cp "${DEPLOYMENT_FILE}" "${ARCHIVE_DIR}/deployment.json"
if [ -f "${DEPLOYMENTS_DIR}/${DEPLOYMENT_NAME}.secrets.json" ]; then
  cp "${DEPLOYMENTS_DIR}/${DEPLOYMENT_NAME}.secrets.json" "${ARCHIVE_DIR}/secrets.json"
  chmod 600 "${ARCHIVE_DIR}/secrets.json"
  echo "  Secrets file copied (chmod 600)"
fi
if [ -f "${DEPLOYMENTS_DIR}/${DEPLOYMENT_NAME}.compliance-ceremony.json" ]; then
  cp "${DEPLOYMENTS_DIR}/${DEPLOYMENT_NAME}.compliance-ceremony.json" "${ARCHIVE_DIR}/compliance-ceremony.json"
  echo "  Compliance ceremony transcript copied"
fi
for pair in "soka:${NETWORK_NAME}-soka-latest.json" "safes:${NETWORK_NAME}-safes.json"; do
  src="${DEPLOYMENTS_DIR}/${pair#*:}"
  if [ -f "${src}" ]; then
    cp "${src}" "${ARCHIVE_DIR}/${pair%%:*}.json"
    echo "  ${pair%%:*}.json copied from ${pair#*:}"
  fi
done
if [ -n "${REGISTER_RESULT:-}" ]; then
  cp "${REGISTER_RESULT}" "${ARCHIVE_DIR}/registration.json"
  echo "  registration.json copied from ${REGISTER_RESULT}"
fi

# 2. Copy constraint systems
echo "[2/7] Copying constraint systems and the key manifest..."
cp "${KEY_MANIFEST}" "${ARCHIVE_DIR}/circuits/manifest.json"
for circuit in "${CIRCUITS[@]}"; do
  src="$(constraint_system "${circuit}")"
  cp "$src" "${ARCHIVE_DIR}/circuits/${circuit}.r1cs"
  echo "  ${circuit}.r1cs ($(wc -c < "$src") bytes)"
done

# 3. Copy verifier Solidity sources
echo "[3/7] Copying verifier sources..."
for verifier in "${VERIFIERS[@]}"; do
  src="${CONTRACTS_DIR}/contracts/verifiers/${verifier}.sol"
  cp "$src" "${ARCHIVE_DIR}/verifiers/${verifier}.sol"
  echo "  ${verifier}.sol"
done
for verifier in "${STUB_VERIFIERS[@]}"; do
  src="${CONTRACTS_DIR}/contracts/verifiers-stub/${verifier}.sol"
  cp "$src" "${ARCHIVE_DIR}/verifiers/${verifier}.sol"
  echo "  ${verifier}.sol (stub)"
done
for verifier in "${VERIFIERS[@]}" "${STUB_VERIFIERS[@]}"; do
  cp "$(compiled_verifier "${verifier}")" "${ARCHIVE_DIR}/verifiers/${verifier}.json"
  echo "  ${verifier}.json (compiled)"
done

identity_problems=$(build_identity_problems "${ARCHIVE_DIR}/circuits" "${ARCHIVE_DIR}/verifiers")
code_problems=$(verifier_code_problems "${ARCHIVE_DIR}/verifiers")
if [ -n "${identity_problems}${code_problems}" ]; then
  echo "ERROR: archived copies differ from the build ${DEPLOYMENT_FILE} records; the files changed during the run:" >&2
  printf '%s\n' "${identity_problems}" "${code_problems}" | sed '/^$/d; s/^/  /' >&2
  exit 1
fi
echo "  Constraint systems and verifier key hashes match the record"
echo "  Verifier runtime code hashes match the record"

# 4. Copy ABIs
echo "[4/7] Copying ABIs..."
for abi in "${ABIS[@]}"; do
  found=$(find "${CONTRACTS_DIR}/artifacts" -name "${abi}.json" -not -name "*.dbg.json" -not -path "*/build-info/*" -print -quit)
  cp "$found" "${ARCHIVE_DIR}/abis/${abi}.json"
  echo "  ${abi}.json"
done

# 5. Verifier and adapter identity
echo "[5/7] Writing identity.json..."
jq '{
  darkPool: .contracts.darkPool,
  keystore: .keystore,
  governanceQueue: .governance.queue,
  settlementHook: {contract: .contracts.darkPool, entrypoint: "settle(bytes,bytes32[])", pairEntrypoint: "settlePair((bytes,bytes32[]),(bytes,bytes32[]))", modules: [.kage // empty | {controller: .settlement, verifier, layout: .moduleLayout}]},
  kage: (.kage // null),
  complianceKeyVerifier: {address: .contracts.complianceKeyVerifier, codeHash: .contractCodeHashes.complianceKeyVerifier},
  circuitIds: .circuitIds,
  verifierSlots: .verifierSlots,
  darkPoolLibraries: {
    Poseidon2: {address: .contracts.poseidon2, codeHash: .contractCodeHashes.poseidon2},
    DarkPoolAdmin: {address: .contracts.darkPoolAdmin, codeHash: .contractCodeHashes.darkPoolAdmin},
    DarkPoolModules: {address: .contracts.darkPoolModules, codeHash: .contractCodeHashes.darkPoolModules},
    OutflowLedger: {address: .contracts.outflowLedger, codeHash: .contractCodeHashes.outflowLedger}
  },
  verifierRegistry: {address: .contracts.verifierRegistry, codeHash: .contractCodeHashes.verifierRegistry, constructorArgs: .constructorArgs.verifierRegistry},
  paymentAdapter: (if .nox == null then null else {address: .contracts.howlPaymentAdapter, codeHash: .contractCodeHashes.howlPaymentAdapter, constructorArgs: .constructorArgs.howlPaymentAdapter} end)
}' "${DEPLOYMENT_FILE}" > "${ARCHIVE_DIR}/identity.json"
echo "  identity.json written"

# 6. Record versions
echo "[6/7] Recording version metadata..."
cat > "${ARCHIVE_DIR}/versions.json" << EOF
{
  "archived_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "solidity": "0.8.28",
  "compiler_settings": "resolved per contract in deployment.json versions.solidity and versions.solidityOverrides",
  "circom": "$(jq -r '.versions.circom' "${DEPLOYMENT_FILE}")",
  "hardhat": "$(npx hardhat --version 2>/dev/null | tail -n 1 || echo 'unknown')",
  "node": "$(node --version 2>/dev/null || echo 'unknown')",
  "archive_name": "${DEPLOYMENT_NAME}"
}
EOF
echo "  versions.json written"

# 7. Compute checksums
echo "[7/7] Computing checksums..."
(cd "${ARCHIVE_DIR}" && find . -type f -not -name "checksums.sha256" | sort | xargs sha256sum > checksums.sha256)
echo "  checksums.sha256 written"

archive_done=1
echo
echo "Archive complete: ${ARCHIVE_DIR}"
echo "Contents:"
find "${ARCHIVE_DIR}" -type f | sort | while read f; do
  echo "  $(basename "$f") ($(wc -c < "$f") bytes)"
done

echo
echo "To push to nox-deployments repo:"
echo "  cd /path/to/nox-deployments"
echo "  cp -r ${ARCHIVE_DIR} ./${DEPLOYMENT_NAME}"
echo "  git add . && git commit -m 'archive: ${DEPLOYMENT_NAME}' && git push"
