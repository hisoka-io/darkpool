#!/usr/bin/env bash
# Backend soundness check for aggregate_2, run after `./measure.sh aggregate_2`: change one word of the first inner
# statement (its nullifier) and prove. The ACVM solves that witness, because it does not evaluate recursive
# verification, so the outer proof must fail `bb verify`; the honest inputs must still verify.
#
#   BB=<native bb 5.3.0> ./tamper_aggregate.sh
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
m=$here/target/measure
BB=${BB:?set BB to a native bb 5.3.0 binary}
[ -f "$m/aggregate_inputs.toml" ] && [ -f "$m/aggregate_2/vk" ] \
  || { echo "tamper_aggregate: run ./measure.sh aggregate_2 first" >&2; exit 1; }
python3 - "$m/aggregate_inputs.toml" "$m/aggregate_bad.toml" <<'PY'
import re, sys
s = open(sys.argv[1]).read()
line = next(l for l in s.splitlines() if l.startswith("statement_a = "))
words = re.findall(r'"(0x[0-9a-f]+)"', line)
words[0] = hex(int(words[0], 16) + 1)
open(sys.argv[2], "w").write(s.replace(line, "statement_a = [" + ", ".join('"%s"' % w for w in words) + "]"))
PY
cd "$here"
status=0
for k in bad inputs; do
  nargo execute --package aggregate_2 -p "../target/measure/aggregate_$k" "agg_$k" >"$m/agg_$k.execute" 2>&1 \
    || { echo "tamper_aggregate: nargo execute failed for $k" >&2; exit 1; }
  "$BB" prove -b target/aggregate_2.json -w "target/agg_$k.gz" -k "$m/aggregate_2/vk" -o "$m/agg_$k" -t evm \
    >"$m/agg_$k.prove" 2>&1
  "$BB" verify -k "$m/aggregate_2/vk" -p "$m/agg_$k/proof" -i "$m/agg_$k/public_inputs" -t evm >"$m/agg_$k.verify" 2>&1
  rc=$?
  echo "aggregate_$k: bb verify rc=$rc ($(tail -1 "$m/agg_$k.verify"))"
  if [ "$k" = bad ] && [ "$rc" -eq 0 ]; then echo "tamper_aggregate: a tampered statement VERIFIED" >&2; status=1; fi
  if [ "$k" = inputs ] && [ "$rc" -ne 0 ]; then echo "tamper_aggregate: the honest statement failed" >&2; status=1; fi
done
exit $status
