#!/usr/bin/env bash
# Source guards over the Noir circuits of packages/circuits, an earlier design kept as a second reading. The pool's
# circuits have theirs in packages/circuits-circom/test.
set -u

CIRCUITS_DIR="${CIRCUITS_DIR:-packages/circuits}"
CIRCUITS_ABS="$(realpath -m "$CIRCUITS_DIR")"
# Baselines count tokens in comment-free source (see code_only below), not lines.
BASELINE_MUL_SITES=0           # guard 4: .mul( / derive_* / assert_subgroup_scalar / check_subgroup /
                               # assert_in_prime_subgroup surface
BASELINE_POS_SITES=8           # guard 5: Poseidon2::hash( call surface
BASELINE_SCALARFIELD_SITES=0   # guard 9: ScalarField tokens (alias / generic-propagation tripwire)
BASELINE_HINT_SITES=0          # guard 11: `unconstrained`/`unsafe` sites outside vendor; each must be bound
                               # by a following constraint
BASELINE_EMBEDDED_CURVE_SITES=4 # guard 12: fixed_base_scalar_mul( / multi_scalar_mul( / embedded_curve_add(
                               # call surface (Grumpkin black boxes)

fail=0
red() { echo "FAIL (guard $1): $2"; fail=1; }

src_grep() { grep -rnE "$1" "$CIRCUITS_DIR" --include='*.nr' | grep -vE "^${CIRCUITS_DIR}/(vendor|target)/"; }
decomment() { grep -vE '^[^:]*:[0-9]+:[[:space:]]*//'; }

# The counting guards (4, 5, 9, 11) measure the circuit constraint surface, so they skip sealed test leaves: a
# non-root module file holding at least one #[test], none of the words `pub`, `impl`, `trait`, `mod`, `comptime`,
# `quote` or `unquote`, no `fn main` declaration, and no attribute other than #[test]. Noir rejects any reference
# to a private item from another module ("is private and not visible from the current module"), and a trait impl
# is the only item with effect outside its module, so no code in such a file can reach a circuit. A file is a
# crate root only as main.nr/lib.nr or through a Nargo.toml `entry` key, which guard 0 rejects (guard 7 rejects
# any Nargo.toml under a target dir, which guard 0 skips). A leaf holds no block comment: Noir nests them, so no
# regex strips them reliably. `fn main` is matched over the whole file, so a newline or line comment between `fn`
# and `main` cannot split the pair. The checks read raw text, so a keyword inside a comment or string only keeps
# a file counted. The prohibition guards (1-3) still scan every file. Measurement crates under experimental/ sit
# outside the counted surface; guard 0 keeps them out of the workspace, and guards 0-3 and 6-8 still read them.
NL=$'\001'
FN_MAIN_RE="(^|[^A-Za-z0-9_])fn([[:space:]]|${NL}|//[^${NL}]*${NL})+main([^A-Za-z0-9_]|$)"
is_test_leaf() {
  case "$(basename "$1")" in main.nr|lib.nr) return 1 ;; esac
  grep -qE '#\[test' "$1" || return 1
  grep -qF '/*' "$1" && return 1
  grep -qwE 'pub|impl|trait|mod|comptime|quote|unquote' "$1" && return 1
  tr '\n' "$NL" < "$1" | grep -aqE "$FN_MAIN_RE" && return 1
  grep -oE '#!?\[[^]]*' "$1" | grep -qvE '^#\[test(\(|$)' && return 1
  return 0
}
TEST_LEAVES="$(find "$CIRCUITS_DIR" -name '*.nr' -not -path "${CIRCUITS_DIR}/vendor/*" -not -path '*/target/*' \
  -not -path "${CIRCUITS_DIR}/experimental/*" \
  | LC_ALL=C sort | while IFS= read -r f; do is_test_leaf "$f" && printf '%s\n' "$f"; done)"
TEST_LEAF_COUNT=$(printf '%s' "$TEST_LEAVES" | grep -c .)

# The counting guards read a code-only copy of every surface file: line comments, block comments (nested, as Noir
# nests them) and string literal contents are blanked by the lexer below, so a trailing comment, a /* */ block or a
# string that names a call cannot hold a count at baseline. They count tokens, not lines, so two call sites on one
# line count twice. An unterminated comment or string fails the guards rather than being guessed at.
command -v python3 >/dev/null 2>&1 || { echo "FAIL (guards 4/5/9/11): python3 is required to strip comments before counting."; exit 1; }
CODE_DIR="$(mktemp -d)"
trap 'rm -rf "$CODE_DIR"' EXIT
find "$CIRCUITS_DIR" -name '*.nr' -not -path "${CIRCUITS_DIR}/vendor/*" -not -path '*/target/*' \
  -not -path "${CIRCUITS_DIR}/experimental/*" | LC_ALL=C sort \
  | awk 'NR == FNR { if ($0 != "") leaf[$0] = 1; next } !($0 in leaf)' <(printf '%s\n' "$TEST_LEAVES") - \
  > "$CODE_DIR/surface-files"
if ! python3 - "$CIRCUITS_DIR" "$CODE_DIR/code" "$CODE_DIR/surface-files" <<'PY'
import os, sys

def code_only(src):
    out, i, n = [], 0, len(src)
    while i < n:
        c, nxt = src[i], src[i + 1:i + 2]
        if c == '/' and nxt == '/':
            j = src.find('\n', i)
            i = n if j < 0 else j
        elif c == '/' and nxt == '*':
            depth, i = 1, i + 2
            while depth:
                if i >= n:
                    raise ValueError('unterminated block comment')
                if src.startswith('/*', i):
                    depth, i = depth + 1, i + 2
                elif src.startswith('*/', i):
                    depth, i = depth - 1, i + 2
                else:
                    out.append('\n' if src[i] == '\n' else '')
                    i += 1
            out.append(' ')
        elif c == 'r' and nxt in ('"', '#') and not (i and (src[i - 1].isalnum() or src[i - 1] == '_')):
            j = i + 1
            while j < n and src[j] == '#':
                j += 1
            if j < n and src[j] == '"':
                close = '"' + '#' * (j - i - 1)
                k = src.find(close, j + 1)
                if k < 0:
                    raise ValueError('unterminated raw string')
                out.append('""' + '\n' * src.count('\n', j, k))
                i = k + len(close)
            else:
                out.append(c)
                i += 1
        elif c == '"':
            j = i + 1
            while j < n and src[j] != '"':
                j += 2 if src[j] == '\\' else 1
            if j >= n:
                raise ValueError('unterminated string literal')
            out.append('""' + '\n' * src.count('\n', i, j))
            i = j + 1
        else:
            out.append(c)
            i += 1
    return ''.join(out)

root, dest, listing = sys.argv[1:4]
bad = 0
with open(listing, encoding='utf-8') as fh:
    paths = [line for line in fh.read().split('\n') if line]
for path in paths:
    try:
        with open(path, encoding='utf-8') as fh:
            text = code_only(fh.read())
    except (ValueError, UnicodeDecodeError) as e:
        print(f"  guards-strip: {path}: {e}")
        bad = 1
        continue
    target = os.path.join(dest, os.path.relpath(path, root))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, 'w', encoding='utf-8') as fh:
        fh.write(text)
sys.exit(bad)
PY
then
  echo "FAIL (guards 4/5/9/11): a circuit source could not be lexed (unterminated comment or string); fix the source."
  exit 1
fi
surface_count() { { grep -rhoE "$1" "$CODE_DIR/code" --include='*.nr' || true; } | wc -l | tr -d ' '; }

# Guard 0: no remote git dependencies in Nargo.toml (vendor locally instead).
if grep -rnE '(^|[^A-Za-z_])("|'"'"')?(git|tag|rev|branch|directory)("|'"'"')?[[:space:]]*=' "$CIRCUITS_DIR" --include=Nargo.toml; then
  red 0 "a circuit Nargo.toml uses a git dependency; vendor it under packages/circuits/vendor/."
fi
# Guard 0 entry layer: an `entry` key makes an arbitrary file the crate root, so a sealed test leaf could compile
# as a circuit while the counting guards skip it. Every crate root must be main.nr or lib.nr.
if grep -rnE '(^|[^A-Za-z0-9_])("|'"'"')?entry("|'"'"')?[[:space:]]*=' "$CIRCUITS_DIR" --include=Nargo.toml | grep -v '/target/'; then
  red 0 "a circuit Nargo.toml sets an 'entry' key; remove it so the crate root is src/main.nr or src/lib.nr."
fi
# Guard 0 experimental fence: the counting guards skip experimental/, so no workspace member may sit there and no
# crate outside it may path-depend on one.
EXP_ABS="$CIRCUITS_ABS/experimental"
EXP_LINKS="$(
  sed -n '/^[[:space:]]*members[[:space:]]*=/,/\]/p' "$CIRCUITS_DIR/Nargo.toml" 2>/dev/null | grep -oE '"[^"]*"' | tr -d '"' \
    | while IFS= read -r m; do
        case "$(realpath -m "$CIRCUITS_ABS/$m")/" in "$EXP_ABS"/*) printf 'member %s\n' "$m" ;; esac
      done
  grep -rnE '(^|[^A-Za-z_])path[[:space:]]*=' "$CIRCUITS_DIR" --include=Nargo.toml | grep -vE '/target/' | while IFS= read -r hit; do
    toml="${hit%%:*}"
    case "$(realpath -m "$(dirname "$toml")")/" in "$EXP_ABS"/*) continue ;; esac
    val="$(printf '%s\n' "$hit" | grep -oE 'path[[:space:]]*=[[:space:]]*"[^"]*"' | head -1 | sed -E 's/.*"([^"]*)"$/\1/')"
    [ -z "$val" ] && continue
    case "$(realpath -m "$(dirname "$toml")/$val")/" in "$EXP_ABS"/*) printf '%s -> %s\n' "$toml" "$val" ;; esac
  done
)"
if [ -n "$EXP_LINKS" ]; then
  red 0 "a workspace member or production dependency resolves under experimental/, which the counting guards skip; move the crate out of experimental/ first."
  printf '%s\n' "$EXP_LINKS" | sed 's/^/  guard0-experimental: /' >&2
fi
# Guards 0/8 deep layer: TOML parse proving every path dep resolves inside packages/circuits.
if command -v python3 >/dev/null 2>&1 && python3 -c 'import tomllib' >/dev/null 2>&1; then
  if ! python3 - "$CIRCUITS_DIR" <<'PY'
import sys, os, glob, tomllib
root = sys.argv[1]
root_abs = os.path.realpath(root)
bad = []
for toml in glob.glob(os.path.join(root, '**', 'Nargo.toml'), recursive=True):
    if os.sep + 'target' + os.sep in toml:
        continue
    try:
        with open(toml, 'rb') as fh:
            data = tomllib.load(fh)
    except Exception as e:
        bad.append(f"{toml}: unparseable TOML ({e})"); continue
    package = data.get('package', {})
    if isinstance(package, dict) and 'entry' in package:
        bad.append(f"{toml}: [package] sets 'entry'; the crate root must be src/main.nr or src/lib.nr")
    for spec_name, spec in (data.get('dependencies', {}) or {}).items():
        if not isinstance(spec, dict):
            bad.append(f"{toml}: dependency '{spec_name}' is not a path table"); continue
        keys = set(spec.keys())
        if keys != {'path'}:
            bad.append(f"{toml}: dependency '{spec_name}' must be a pure path dep (keys={sorted(keys)})"); continue
        tgt = os.path.realpath(os.path.join(os.path.dirname(toml), spec['path']))
        if os.path.commonpath([tgt, root_abs]) != root_abs:
            bad.append(f"{toml}: dependency '{spec_name}' path escapes packages/circuits -> {spec['path']}")
for b in bad:
    print("  guard0/8-deep:", b)
sys.exit(1 if bad else 0)
PY
  then red 0 "TOML allowlist rejected a circuit Nargo.toml (non-path source, escaping path, or an entry key)."; fi
  DEEP_TOML=ok
else
  DEEP_TOML=skipped
  echo "NOTE: python3+tomllib unavailable; guards 0/8 deep TOML parse skipped (grep + realpath layers still ran)."
fi

# Guard 1: no ScalarField<64>. Any width change moves the VKs, so adopting one stays a reviewed change.
if src_grep 'ScalarField[[:space:]]*(::)?[[:space:]]*<[[:space:]]*64[[:space:]]*>' | decomment | grep .; then
  red 1 "ScalarField<64> in circuit code; a width change moves the VKs, so land it as a reviewed VK re-pin that updates this guard."
fi

# Guard 2: no msm() library call. Curve arithmetic goes through the Grumpkin black boxes that guard 12 pins, so a
# library msm would add a curve site that no guard reviews.
if src_grep '(^|[^A-Za-z0-9_])msm[[:space:]]*(::[^(]*)?\(' | decomment | grep .; then
  red 2 "msm() call site; use the std embedded-curve black boxes so guard 12 counts the site and its base check gets reviewed."
fi

# Guard 3: no Poseidon2 streaming/Hasher API (diverges from the array API); force Poseidon2::hash.
if src_grep 'Poseidon2Hasher|std::hash::Hasher|perform_duplex|\.absorb[[:space:]]*\(|\.squeeze[[:space:]]*\(|derive\(Hash\)' \
     | decomment | grep .; then
  red 3 "Poseidon2 streaming/Hasher API (can diverge from the array API); use Poseidon2::hash."
fi

# Guard 4: pins the Noir-source scalar-mul surface at zero. Every curve operation is a Grumpkin black box (guard 12);
# a Noir-source multiplication brings back decomposition hints that guard 12 does not see.
MUL=$(surface_count '\.mul[[:space:]]*\(|derive_public_key|derive_shared_key|assert_subgroup_scalar|check_subgroup|assert_in_prime_subgroup')
if [ "$MUL" -ne "$BASELINE_MUL_SITES" ]; then
  red 4 "Noir-source scalar-mul surface changed ($MUL vs baseline $BASELINE_MUL_SITES); curve operations go through the black boxes guard 12 pins; bound every new site's scalar and point, then re-baseline."
fi

# Guard 5: pins the Poseidon2::hash surface; a deviation forces manual array-length review.
POS=$(surface_count 'Poseidon2::hash[[:space:]]*\(')
if [ "$POS" -ne "$BASELINE_POS_SITES" ]; then
  red 5 "Poseidon2::hash surface changed ($POS vs baseline $BASELINE_POS_SITES); confirm each passes message length == array length, then re-baseline."
fi

# Guard 6: vendored crypto must match its frozen sha256 manifest.
VENDOR_DIR="$CIRCUITS_DIR/vendor"
HASH_FILE="$VENDOR_DIR/VENDOR-HASHES.sha256"
if [ ! -f "$HASH_FILE" ]; then
  red 6 "vendor hash manifest missing ($HASH_FILE); regenerate it from the vendored tree."
else
  live_hashes=$(find "$VENDOR_DIR" \( -name '*.nr' -o -name 'Nargo.toml' \) | LC_ALL=C sort | xargs sha256sum)
  if ! diff <(printf '%s\n' "$live_hashes") "$HASH_FILE" >/dev/null 2>&1; then
    red 6 "vendored source drift vs VENDOR-HASHES.sha256 (a vendored .nr/Nargo.toml was added, deleted, or edited); revert, or re-baseline only if this is a reviewed vendor bump."
    diff <(printf '%s\n' "$live_hashes") "$HASH_FILE" | sed 's/^/  guard6-drift: /' >&2
  fi
fi

# Guard 7: no symlinks or nested vendor/target dirs, which evade the name-based grep scanner.
if find "$CIRCUITS_DIR" -type l | grep -q .; then
  red 7 "symlink under packages/circuits; circuit source must be real files (a symlinked dir escapes find/grep guards)."
  find "$CIRCUITS_DIR" -type l | sed 's/^/  guard7-symlink: /' >&2
fi
# Guards 0 and 8 skip Nargo.toml files under a target dir (build output), so no crate may live there.
TARGET_TOML="$(find "$CIRCUITS_DIR" -name Nargo.toml -printf '%P\n' | grep -E '(^|/)target/')"
if [ -n "$TARGET_TOML" ]; then
  red 7 "a Nargo.toml under a 'target' directory is skipped by the TOML guards; move the crate out of the build-output path."
  printf '%s\n' "$TARGET_TOML" | sed 's/^/  guard7-target-toml: /' >&2
fi
NESTED_MODDIR="$(find "$CIRCUITS_DIR" -type d \( -name vendor -o -name target \) -path '*/src/*')"
if [ -n "$NESTED_MODDIR" ]; then
  red 7 "a 'vendor'/'target' directory nested under a src/ tree evades name-based scanning; rename the module."
  printf '%s\n' "$NESTED_MODDIR" | sed 's/^/  guard7-nested: /' >&2
fi

# Guard 8: grep fallback that path deps resolve inside packages/circuits.
ESCAPES="$(grep -rnE '(^|[^A-Za-z_])path[[:space:]]*=' "$CIRCUITS_DIR" --include=Nargo.toml | grep -vE '/target/' | while IFS= read -r hit; do
  toml="${hit%%:*}"
  val="$(printf '%s\n' "$hit" | grep -oE 'path[[:space:]]*=[[:space:]]*"[^"]*"' | head -1 | sed -E 's/.*"([^"]*)"$/\1/')"
  [ -z "$val" ] && continue
  resolved="$(realpath -m "$(dirname "$toml")/$val")"
  case "$resolved/" in "$CIRCUITS_ABS"/*) : ;; *) printf '%s -> %s\n' "$toml" "$val" ;; esac
done)"
if [ -n "$ESCAPES" ]; then
  red 8 "a circuit Nargo.toml path-dep resolves outside packages/circuits; keep every dependency inside the tree."
  printf '%s\n' "$ESCAPES" | sed 's/^/  guard8-escape: /' >&2
fi

# Guard 9: pins ScalarField occurrences so an alias or generic cannot evade guard 1's width check.
SFCNT=$(surface_count 'ScalarField')
if [ "$SFCNT" -ne "$BASELINE_SCALARFIELD_SITES" ]; then
  red 9 "ScalarField surface changed ($SFCNT vs baseline $BASELINE_SCALARFIELD_SITES); confirm no <64> width (direct, aliased, or generic-propagated) is introduced, then re-baseline."
fi

# Guard 11: pins the unconstrained-hint surface; a hint is only as safe as the constraint that binds it.
HINTS=$(surface_count 'unconstrained[[:space:]]+fn|unsafe[[:space:]]*\{')
if [ "$HINTS" -ne "$BASELINE_HINT_SITES" ]; then
  red 11 "unconstrained-hint surface changed ($HINTS vs baseline $BASELINE_HINT_SITES); every hint MUST be bound by a following constraint -- prove it, then re-baseline."
fi

# Guard 12: pins the Grumpkin black-box surface, which guard 4 does not see. The black boxes do not check that a
# variable base is on the curve, so each new site needs an assert_valid_point (or the fixed generator) on every base.
ECC=$(surface_count '(^|[^A-Za-z0-9_])(fixed_base_scalar_mul|multi_scalar_mul|embedded_curve_add)[[:space:]]*\(')
if [ "$ECC" -ne "$BASELINE_EMBEDDED_CURVE_SITES" ]; then
  red 12 "embedded-curve call surface changed ($ECC vs baseline $BASELINE_EMBEDDED_CURVE_SITES); confirm every variable MSM base is checked by assert_valid_point first, then re-baseline."
fi

# Guard 13: the fixtures crate holds test witness builders and is a plain dependency of every circuit crate (Noir has
# no dev-dependencies), so only sealed test leaves may name it; a circuit body that reached it would compile.
FIX=$({ grep -rlE '(^|[^A-Za-z0-9_])fixtures([^A-Za-z0-9_]|$)' "$CODE_DIR/code" --include='*.nr' || true; } \
  | grep -vE "^$CODE_DIR/code/fixtures/" || true)
if [ -n "$FIX" ]; then
  red 13 "fixtures named outside a sealed test leaf: $(printf '%s' "$FIX" | sed "s|^$CODE_DIR/code/||" | tr '\n' ' '); keep every use in a sealed test leaf (the crate's tests.nr, with no pub, mod or impl)."
fi

if [ "$fail" -eq 0 ]; then
  echo "circuit-guards: all 13 guards pass (git-dep=0, deep-toml=$DEEP_TOML, scalarfield64=0, msm=0, hasher=0, vendor-hash=ok, structural=ok, path-escape=0, mul-sites=$MUL, poseidon-sites=$POS, scalarfield-sites=$SFCNT, hint-sites=$HINTS, embedded-curve-sites=$ECC, fixtures-outside-tests=0, test-leaves-skipped=$TEST_LEAF_COUNT)."
fi
exit "$fail"
