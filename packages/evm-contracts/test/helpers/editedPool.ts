import { artifacts, ethers, run } from "hardhat";
import {
  TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD,
  TASK_COMPILE_SOLIDITY_RUN_SOLC,
  TASK_COMPILE_SOLIDITY_RUN_SOLCJS,
} from "hardhat/builtin-tasks/task-names";
import type { CompilerInput, CompilerOutput, SolcBuild } from "hardhat/types";
import {
  DARK_POOL_LIBRARIES,
  type DarkPoolLibraryName,
} from "../../scripts/darkpool-libraries";

/** One source edit: `from` must stand in `file` exactly once. */
export interface SourceEdit {
  file: string;
  from: string;
  to: string;
}

const DARK_POOL = "contracts/DarkPool.sol";

/** Compiles DarkPool and its libraries as this checkout does, with `edits` applied, and deploys the implementation. */
export async function deployEditedPool(edits: SourceEdit[]): Promise<string> {
  const info = await artifacts.getBuildInfo(`${DARK_POOL}:DarkPool`);
  if (info === undefined) throw new Error(`no build info of ${DARK_POOL}`);
  const input: CompilerInput = structuredClone(info.input);
  for (const { file, from, to } of edits) {
    const parts = input.sources[file]?.content.split(from) ?? [];
    if (parts.length !== 2)
      throw new Error(`${file} holds "${from}" ${parts.length - 1} times`);
    input.sources[file].content = parts.join(to);
  }
  const own = Object.entries(DARK_POOL_LIBRARIES).filter(
    ([name]) => name !== "Poseidon2",
  );
  input.settings.outputSelection = Object.fromEntries(
    [["DarkPool", DARK_POOL], ...own].map(([name, source]) => [
      source,
      { [name]: ["abi", "evm.bytecode"] },
    ]),
  );
  const build: SolcBuild = await run(TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD, {
    quiet: true,
    solcVersion: info.solcVersion,
  });
  const output: CompilerOutput = await run(
    build.isSolcJs
      ? TASK_COMPILE_SOLIDITY_RUN_SOLCJS
      : TASK_COMPILE_SOLIDITY_RUN_SOLC,
    build.isSolcJs
      ? { input, solcJsPath: build.compilerPath }
      : { input, solcPath: build.compilerPath, solcVersion: info.solcVersion },
  );

  const [signer] = await ethers.getSigners();
  const deployed: Partial<Record<DarkPoolLibraryName, string>> = {
    Poseidon2: await (
      await (await ethers.getContractFactory("Poseidon2")).deploy()
    ).getAddress(),
  };
  const deploy = async (source: string, name: string): Promise<string> => {
    const compiled = output.contracts?.[source]?.[name];
    if (compiled === undefined)
      throw new Error(`the edited ${name} does not compile`);
    let code = compiled.evm.bytecode.object;
    for (const libs of Object.values(compiled.evm.bytecode.linkReferences))
      for (const [library, slots] of Object.entries(libs)) {
        const address = deployed[library as DarkPoolLibraryName];
        if (address === undefined)
          throw new Error(`${name} links ${library}, which is not deployed`);
        for (const { start, length } of slots)
          code =
            code.slice(0, start * 2) +
            address.slice(2).toLowerCase() +
            code.slice((start + length) * 2);
      }
    const contract = await new ethers.ContractFactory(
      compiled.abi,
      `0x${code}`,
      signer,
    ).deploy();
    return contract.getAddress();
  };
  for (const name of [
    "OutflowLedger",
    "DarkPoolAdmin",
    "DarkPoolModules",
  ] as const)
    deployed[name] = await deploy(DARK_POOL_LIBRARIES[name], name);
  return deploy(DARK_POOL, "DarkPool");
}

/** The tree node with each level's word one higher. */
export const SHIFTED_LEVEL: SourceEdit = {
  file: "contracts/libraries/MerkleTreeLib.sol",
  from: "level.toField()",
  to: "(level + 1).toField()",
};

/** The leaf hash under another capacity tag. */
export const OTHER_LEAF_TAG: SourceEdit = {
  file: "contracts/libraries/NoteLib.sol",
  from: "TAG_LEAF = 0x450c025ae6a1c343;",
  to: "TAG_LEAF = 0x450c025ae6a1c344;",
};
