#!/usr/bin/env bash
# Anti-drift guard: the mirrored add_binding and width_binding bodies must match the vendored constraint code.
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
VENDOR_DIR="$HERE/../../../circuits/vendor/noir-edwards/src"
LIB="$VENDOR_DIR/lib.nr"
SCALAR="$VENDOR_DIR/scalar_field.nr"
MIRROR="$HERE/src/main.nr"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for f in "$LIB" "$SCALAR" "$MIRROR"; do
  [ -f "$f" ] || { echo "FAIL: source not found at $f"; exit 1; }
done

norm() { sed -E 's#[[:space:]]//.*$##' | grep -vE '^\s*//' | grep -vE '^\s*$' | sed -E 's#[[:space:]]+# #g; s/^ //; s/ $//'; }

# region <file> <start-ERE> <end-ERE>: from the line after the first start match through the first end match.
region() {
  local s e
  s=$(grep -nE "$2" "$1" | head -1 | cut -d: -f1)
  [ -n "$s" ] || return 1
  e=$(PAT="$3" awk -v s="$s" 'NR>s && $0 ~ ENVIRON["PAT"] {print NR; exit}' "$1")
  [ -n "$e" ] || return 1
  sed -n "$((s + 1)),${e}p" "$1" | norm
}

ADD_START='let \(x, y, lambda\) = unsafe \{ __add_unconstrained'
ADD_END='assert\(y1y2x1x2 == lambda\);'
region "$LIB" "$ADD_START" "$ADD_END" > "$WORK/add-vend" \
  || { echo "FAIL: could not locate the vendored add_internal constraint body"; exit 1; }
region "$MIRROR" '^\) -> \(Field, Field\) \{$' "$ADD_END" > "$WORK/add-mir" \
  || { echo "FAIL: could not locate add_binding in the mirror"; exit 1; }
diff -q "$WORK/add-vend" "$WORK/add-mir" >/dev/null || {
  echo "FAIL: add_binding has DRIFTED from the vendored add_internal (< vendored, > mirror)"
  diff "$WORK/add-vend" "$WORK/add-mir"
  exit 1
}

abl_start=$(grep -n '^fn add_binding_ablated(' "$MIRROR" | head -1 | cut -d: -f1)
[ -n "$abl_start" ] || { echo "FAIL: could not locate add_binding_ablated"; exit 1; }
tail -n "+$abl_start" "$MIRROR" > "$WORK/abl-src"
region "$WORK/abl-src" '^\) -> \(Field, Field\) \{$' 'assert\(y1y2x1x2 == y1y2x1x2\);' > "$WORK/add-abl" \
  || { echo "FAIL: could not locate the ablated body"; exit 1; }
EXPECTED_DELTA='< assert(y1y2x1x2 == lambda);
> assert(y1y2x1x2 == y1y2x1x2);'
ACTUAL_DELTA=$(diff "$WORK/add-mir" "$WORK/add-abl" | grep -E '^[<>]')
[ "$ACTUAL_DELTA" = "$EXPECTED_DELTA" ] || {
  echo "FAIL: the ablated twin differs from add_binding by more than the lambda binding."
  echo "  expected:"; echo "$EXPECTED_DELTA" | sed 's/^/    /'
  echo "  actual:"; echo "$ACTUAL_DELTA" | sed 's/^/    /'
  exit 1
}

WIDTH_END='assert\(acc - skew as Field == x\);'
region "$SCALAR" 'if \(N < 64\) \{' "$WIDTH_END" > "$WORK/width-vend" \
  || { echo "FAIL: could not locate the vendored width < 64 binding"; exit 1; }
region "$MIRROR" '^fn width_binding<let N: u32>' "$WIDTH_END" > "$WORK/width-mir" \
  || { echo "FAIL: could not locate width_binding in the mirror"; exit 1; }
diff -q "$WORK/width-vend" "$WORK/width-mir" >/dev/null || {
  echo "FAIL: width_binding has DRIFTED from the vendored ScalarField::from (< vendored, > mirror)"
  diff "$WORK/width-vend" "$WORK/width-mir"
  exit 1
}

echo "OK: add_binding matches the vendored add_internal constraint body"
echo "OK: the ablated twin differs by exactly the lambda binding"
echo "OK: width_binding matches the vendored ScalarField::from width < 64 binding"
exit 0
