// The live pool's caps, read only: what a page meets as ABOVE_LIMIT.
import { Contract, JsonRpcProvider, formatUnits } from "ethers";
import { HOWL_SEPOLIA } from "../dist/client.js";

const { config, tokens, rpcUrls } = HOWL_SEPOLIA;
const node = new JsonRpcProvider(rpcUrls[0], 11155111, { staticNetwork: true });
const pool = new Contract(
  config.pool,
  [
    "function assetPolicy() view returns (address)",
    "function outflowRemaining(address) view returns (uint256,uint256,uint256)",
    "function exitQueue() view returns (address)",
  ],
  node,
);
const policy = new Contract(
  await pool.assetPolicy(),
  [
    "function ruleOf(address) view returns (tuple(bool allowed, bool denied, bool capped, uint128 depositCap, uint128 poolCap))",
    "function capsLifted() view returns (bool)",
  ],
  node,
);
for (const t of tokens) {
  const rule = await policy.ruleOf(t.address);
  const [instant, total, next] = await pool.outflowRemaining(t.address);
  const u = (v) => formatUnits(v, t.decimals);
  console.log(
    `${t.symbol}: one deposit ${u(rule.depositCap)}, pool ${u(rule.poolCap)}, capped ${rule.capped}, lifted ${await policy.capsLifted()}; leaves at once ${u(instant)}, in all ${u(total)}, next window ${new Date(Number(next) * 1000).toISOString()}`,
  );
}
process.exit(0);
