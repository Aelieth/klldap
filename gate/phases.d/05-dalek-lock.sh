# shellcheck shell=bash
# deny.toml ignores RUSTSEC-2026-0620 by id, so a 5.0.x copy would be hidden too.
# Every curve25519-dalek in Cargo.lock is 4.x or 5.1.0 or later.

D="$(phase_dir)"
dalek_lock="$GATE_ROOT/../Cargo.lock"
if [ ! -f "$dalek_lock" ]; then
    p_bad "Cargo.lock is missing ($dalek_lock)"
    return 0
fi
if got=$(python3 - "$dalek_lock" <<'PY'
import pathlib, re, sys
text = pathlib.Path(sys.argv[1]).read_text()
found = re.findall('(?m)^name = "curve25519-dalek"\nversion = "([^"]+)"', text)
def good(v):
    p = [int(x) for x in v.split(".")]
    p += [0] * (3 - len(p))
    if p[0] == 4:
        return True
    return tuple(p[:3]) >= (5, 1, 0)
bad = [v for v in found if not good(v)]
print(" ".join(found) if found else "none")
sys.exit(0 if found and not bad else 1)
PY
); then
    printf '%s\n' "$got" >"$D/versions.txt"
    p_ok "Cargo.lock curve25519-dalek is 4.x or 5.1.0 or later: $got"
else
    printf '%s\n' "${got:-none}" >"$D/versions.txt"
    p_bad "Cargo.lock curve25519-dalek is outside 4.x and 5.1.0 or later: ${got:-none}"
fi
