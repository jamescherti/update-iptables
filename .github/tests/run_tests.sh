#!/usr/bin/env bash
#
# Author: James Cherti
# URL: https://github.com/jamescherti/update-iptables
# Version: 1.0.3
#
# Description:
# ------------
# Sandbox functional tests for update-iptables.sh using fake iptables
# binaries (.github/tests/fake). The suite runs unprivileged: every
# absolute path is redirected into a temporary sandbox and the root check
# is stubbed out in the sandbox copy only. Exit code 0 means all assertions
# passed.
#
# License:
# --------
# Copyright (C) 2012-2026 James Cherti
#
# Distributed under terms of the GNU General Public License version 3.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#

set -u -o pipefail

TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Locate update-iptables.sh by searching parent directories, so the suite
# works no matter where it sits in the tree (e.g. tests/ or .github/tests/).
SRC=""
SEARCH_DIR="$TESTS_DIR"
while [[ "$SEARCH_DIR" != "/" ]]; do
  if [[ -f "$SEARCH_DIR/update-iptables.sh" ]]; then
    SRC="$SEARCH_DIR/update-iptables.sh"
    break
  fi
  SEARCH_DIR="$(dirname "$SEARCH_DIR")"
done
if [[ -z "$SRC" ]]; then
  echo "Error: update-iptables.sh not found above $TESTS_DIR." >&2
  exit 1
fi

SB="$(mktemp -d)"
trap 'rm -rf "$SB"' EXIT

export FAKE_STATE="$SB/run/state"
export PATH="$TESTS_DIR/fake:$PATH"

SCRIPT="$SB/update-iptables.sh"

rm -rf "$SB/run"
mkdir -p "$SB/run/rules.d"

cp "$SRC" "$SCRIPT"

# Relocate every absolute path into the sandbox and stub out the root
# check (sandbox copy only).
declare -A RELOCATE=(
  [_UI_FIRST_SUCCESSFUL_RUN_FILE]="$SB/run/first-run"
  [_UI_IPTABLES_FILE_BEFORE]="$SB/run/rules-v4.before"
  [_UI_IPTABLES_FILE_AFTER]="$SB/run/rules-v4.after"
  [_UI_UPDATE_IPTABLES_CFG_FILE]="$SB/run/rules.rules"
  [_UI_UPDATE_IPTABLES_RULES_CFG_DIR]="$SB/run/rules.d"
)
for var in "${!RELOCATE[@]}"; do
  sed -i "s|^$var=.*|$var=\"${RELOCATE[$var]}\"|" "$SCRIPT"
done
sed -i 's|if ((EUID != 0)); then|if false; then|' "$SCRIPT"
chmod +x "$SCRIPT"

# Fail loudly if a relocation did not apply: a silent sed mismatch would
# make the whole suite test the wrong paths.
for var in "${!RELOCATE[@]}"; do
  if ! grep -q "^$var=\"$SB/" "$SCRIPT"; then
    echo "Error: failed to relocate $var in the sandbox copy." >&2
    echo "update-iptables.sh changed; update .github/tests/run_tests.sh." >&2
    exit 1
  fi
done
bash -n "$SCRIPT"

cat >"$SB/run/rules.rules" <<'EOF'
ui_set_drop_policy
ui_drop_invalid
ui_allow_established UI_INPUT UI_OUTPUT
ui_allow_loopback
ui_input_allow_ping
ui_allow_output_users root
ui_create_chain UI_CUSTOM
ui_link_chain UI_INPUT UI_CUSTOM
ip46tables -F UI_CUSTOM
iptables -A UI_CUSTOM -p tcp --dport 8080 -j ACCEPT
ip6tables -A UI_CUSTOM -p tcp --dport 8080 -j ACCEPT
EOF

cat >"$SB/run/rules.d/20-logging.rules" <<'EOF'
ui_enable_logging
EOF

fail=0

check() {
  # check ok|no <description>
  if [[ "$1" == "ok" ]]; then
    echo "PASS: $2"
  else
    echo "FAIL: $2"
    fail=1
  fi
}

echo "===== TEST 1: -h help ====="
out=$("$SCRIPT" -h 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
  check ok "help exits 0"
else
  check no "help exits 0"
fi
if grep -q -- '\[-h\] \[-v\] \[flush\]' <<<"$out"; then
  check ok "usage has no removed -r flag"
else
  check no "usage has no removed -r flag"
fi

echo "===== TEST 2: removed -r flag rejected ====="
out=$("$SCRIPT" -r 2>&1)
rc=$?
if [[ $rc -eq 1 ]] && grep -q "Invalid option" <<<"$out"; then
  check ok "-r rejected with exit 1"
else
  check no "-r rejected with exit 1"
fi

echo "===== TEST 3: happy path run ====="
out=$("$SCRIPT" 2>&1)
rc=$?
echo "$out" | tail -6
if [[ $rc -eq 0 ]]; then
  check ok "run exits 0"
else
  check no "run exits 0"
fi
if grep -q "^Success!$" <<<"$out"; then
  check ok "Success printed"
else
  check no "Success printed"
fi
if [[ -f "$SB/run/first-run" ]]; then
  check ok "first-run marker created"
else
  check no "first-run marker created"
fi
if [[ -s "$SB/run/rules-v4.after" ]]; then
  check ok "after snapshot non-empty"
else
  check no "after snapshot non-empty"
fi

echo "===== TEST 4: state assertions ====="
if python3 - "$SB/run" <<'PYEOF'; then
import json, sys
sb = sys.argv[1]
v4 = json.load(open(sb + "/state.v4"))
v6 = json.load(open(sb + "/state.v6"))
f4 = v4["tables"]["filter"]
f6 = v6["tables"]["filter"]
assertions = [
    # default-deny policies applied by ui_set_drop_policy
    (v4["policy"]["filter"]["INPUT"] == "DROP", "v4 INPUT policy DROP"),
    (v4["policy"]["filter"]["OUTPUT"] == "DROP", "v4 OUTPUT policy DROP"),
    (v4["policy"]["filter"]["FORWARD"] == "DROP", "v4 FORWARD policy DROP"),
    (v6["policy"]["filter"]["INPUT"] == "DROP", "v6 INPUT policy DROP"),
    # base chains jump to managed chains at position 1
    (f4["INPUT"][0] == "-j UI_INPUT", "v4 INPUT jumps to UI_INPUT first"),
    (f4["FORWARD"][0] == "-j UI_FORWARD",
     "v4 FORWARD jumps UI_FORWARD first"),
    (f4["OUTPUT"][0] == "-j UI_OUTPUT", "v4 OUTPUT jumps UI_OUTPUT first"),
    (f6["INPUT"][0] == "-j UI_INPUT", "v6 INPUT jumps to UI_INPUT first"),
    # ui_drop_invalid inserts at position 1, but later helpers insert at
    # position 1 too; assert membership instead of exact position.
    (any("--ctstate INVALID" in r for r in f4["UI_INPUT"]),
     "v4 INVALID drop in UI_INPUT"),
    # custom chain created for both protocols and linked
    ("-p tcp --dport 8080 -j ACCEPT" in f4["UI_CUSTOM"],
     "v4 UI_CUSTOM rule present"),
    ("-p tcp --dport 8080 -j ACCEPT" in f6["UI_CUSTOM"],
     "v6 UI_CUSTOM rule present"),
    ("-j UI_CUSTOM" in f4["UI_INPUT"], "UI_CUSTOM linked into UI_INPUT"),
    (f4["UI_INPUT"][0] == "-j UI_CUSTOM",
     "UI_CUSTOM jump first (last -I wins)"),
    # ping rules
    (any("--icmp-type echo-request" in r for r in f4["UI_INPUT"]),
     "v4 ping rule"),
    (any("--icmpv6-type echo-request" in r for r in f6["UI_INPUT"]),
     "v6 ping rule"),
    # loopback anti-spoofing rules
    (any(r == "-s 127.0.0.0/8 ! -i lo -j DROP" for r in f4["UI_INPUT"]),
     "v4 lo anti-spoof"),
    (any(r == "-s ::1/128 ! -i lo -j DROP" for r in f6["UI_INPUT"]),
     "v6 lo anti-spoof"),
    # established rules
    (any("--ctstate ESTABLISHED,RELATED" in r for r in f4["UI_INPUT"]),
     "v4 established UI_INPUT"),
    # logging chains attached and populated
    ("-j LOGGING_UI_INPUT" in f4["UI_INPUT"], "LOGGING_UI_INPUT attached"),
    (any("-j LOG " in r for r in f4["LOGGING_UI_INPUT"]),
     "LOG rule present"),
    # nat: v4 only (the v6 fake has no nat table, guards must skip it)
    ("nat" not in v6["tables"], "v6 nat guards held (no nat table touched)"),
    ("UI_PREROUTING" in v4["tables"]["nat"],
     "v4 nat UI_PREROUTING created"),
    ("-j UI_POSTROUTING" in v4["tables"]["nat"]["POSTROUTING"],
     "v4 nat POSTROUTING jump"),
    ("-j UI_OUTPUT" in v4["tables"]["nat"]["OUTPUT"], "v4 nat OUTPUT jump"),
]
bad = [name for okflag, name in assertions if not okflag]
for okflag, name in assertions:
    print(("PASS: " if okflag else "FAIL: ") + name)
sys.exit(1 if bad else 0)
PYEOF
  :
else
  fail=1
fi

echo "===== TEST 5: idempotent second run ====="
out=$("$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
  check ok "second run exits 0"
else
  check no "second run exits 0"
fi
if grep -q "Nothing has changed." <<<"$out"; then
  check ok "diff reports no change"
else
  check no "diff reports no change"
fi

echo "===== TEST 6: failure path locks down policies ====="
rm -f "$SB/run/first-run"
cat >"$SB/run/rules.d/99-fail.rules" <<'EOF'
iptables -A UI_INPUT --force-fail -j ACCEPT
EOF
out=$("$SCRIPT" 2>&1)
rc=$?
echo "$out" | tail -4
if [[ $rc -ne 0 ]]; then
  check ok "failing run exits nonzero (rc=$rc)"
else
  check no "failing run exits nonzero (rc=$rc)"
fi
if grep -q "ERROR with iptables!" <<<"$out"; then
  check ok "lockdown message"
else
  check no "lockdown message"
fi
if grep -q "Bad rule in rule specification" <<<"$out"; then
  check ok "iptables error shown"
else
  check no "iptables error shown"
fi
if [[ ! -e "$SB/run/first-run" ]]; then
  check ok "first-run NOT created on failure"
else
  check no "first-run NOT created on failure"
fi
if python3 - "$SB/run" <<'PYEOF'; then
import json, sys
v4 = json.load(open(sys.argv[1] + "/state.v4"))
v6 = json.load(open(sys.argv[1] + "/state.v6"))
pol4 = v4["policy"]["filter"]
pol6 = v6["policy"]["filter"]
assert all(pol4[c] == "DROP" for c in ("INPUT", "OUTPUT", "FORWARD")), pol4
assert all(pol6[c] == "DROP" for c in ("INPUT", "OUTPUT", "FORWARD")), pol6
print("PASS: all policies locked to DROP after failure")
PYEOF
  :
else
  check no "all policies locked to DROP after failure"
  fail=1
fi

echo "===== TEST 6b: lockdown failure shows all errors and exits 1 ====="
rm -f "$SB/run/first-run"
out=$(FAKE_POLICY_FAIL=v6 "$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 1 ]]; then
  check ok "lockdown failure exits 1 (rc=$rc)"
else
  check no "lockdown failure exits 1 (rc=$rc)"
fi
nwarn=$(grep -c "Warning: failed to set IPv6" <<<"$out")
if [[ $nwarn -eq 3 ]]; then
  check ok "all 3 IPv6 lockdown errors shown"
else
  check no "all 3 IPv6 lockdown errors shown (got $nwarn)"
fi
if grep -q "ERROR with iptables!" <<<"$out"; then
  check ok "original failure still reported"
else
  check no "original failure still reported"
fi
if python3 - "$SB/run" <<'PYEOF'; then
import json, sys
v4 = json.load(open(sys.argv[1] + "/state.v4"))
pol4 = v4["policy"]["filter"]
assert all(pol4[c] == "DROP" for c in ("INPUT", "OUTPUT", "FORWARD")), pol4
print("PASS: IPv4 lockdown still applied despite IPv6 failures")
PYEOF
  :
else
  fail=1
fi

echo "===== TEST 7: flush loop guards, real -F errors ====="
rm -f "$SB/run/rules.d/99-fail.rules"
# Chains absent from nat/mangle must be skipped by the guards, not an error
out=$("$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
  check ok "run exits 0 (chains absent from nat/mangle)"
else
  check no "run exits 0 (chains absent from nat/mangle): $out"
fi
# A real -F failure must abort the run instead of being swallowed
out=$(FAKE_F_FAIL_CHAIN=UI_INPUT "$SCRIPT" 2>&1)
rc=$?
if [[ $rc -ne 0 ]]; then
  check ok "real -F failure aborts run (rc=$rc)"
else
  check no "real -F failure aborts run (rc=$rc)"
fi
if echo "$out" | grep -q "ERROR with iptables!"; then
  check ok "failure reported"
else
  check no "failure reported"
fi
out=$("$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
  check ok "recovery run exits 0"
else
  check no "recovery run exits 0: $out"
fi

echo "===== TEST 8: config trust and robustness ====="
# Asymmetric logging chain state (v4 present, v6 absent) must self-heal
if python3 - "$SB/run/state.v6" <<'PYEOF'; then
import json, sys
st = json.load(open(sys.argv[1]))
del st["tables"]["filter"]["LOGGING_UI_INPUT"]
json.dump(st, open(sys.argv[1], "w"))
PYEOF
  :
else
  check no "test setup: delete v6 LOGGING_UI_INPUT from fake state"
fi
out=$("$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
  check ok "asymmetric logging chains self-heal (rc=$rc)"
else
  check no "asymmetric logging chains self-heal (rc=$rc)"
fi
if python3 - "$SB/run/state.v6" <<'PYEOF'; then
import json, sys
st = json.load(open(sys.argv[1]))
assert "LOGGING_UI_INPUT" in st["tables"]["filter"]
PYEOF
  check ok "v6 LOGGING_UI_INPUT recreated"
else
  check no "v6 LOGGING_UI_INPUT recreated"
fi

# An unreadable rules file must abort instead of being silently skipped.
# Skip when running as root: root can read any file regardless of mode.
if [[ $EUID -ne 0 ]]; then
  printf 'ui_input_allow_ping\n' >"$SB/run/rules.d/50-unreadable.rules"
  chmod 000 "$SB/run/rules.d/50-unreadable.rules"
  out=$("$SCRIPT" 2>&1)
  rc=$?
  if [[ $rc -ne 0 ]] && grep -q "cannot read rules file" <<<"$out"; then
    check ok "unreadable rules file aborts (rc=$rc)"
  else
    check no "unreadable rules file aborts (rc=$rc)"
  fi
  rm -f "$SB/run/rules.d/50-unreadable.rules"
else
  echo "SKIP: unreadable rules file test (running as root)"
fi

# Owner check wiring: a sandbox copy with the -O test inverted must abort
# SC2016: the single-quoted sed patterns must not expand, $path is literal.
# shellcheck disable=SC2016
sed 's/if \[\[ ! -O "\$path" \]\]/if [[ -O "$path" ]]/' \
  "$SCRIPT" >"$SB/ui-inverted-owner.sh"
chmod +x "$SB/ui-inverted-owner.sh"
# SC2016: the pattern must not expand, $path is literal in the copy.
# shellcheck disable=SC2016
if ! grep -qF 'if [[ -O "$path" ]]' "$SB/ui-inverted-owner.sh"; then
  check no "test setup: invert the rules-owner check in the sandbox copy"
fi
out=$("$SB/ui-inverted-owner.sh" 2>&1)
rc=$?
if [[ $rc -eq 1 ]] && grep -q "not owned by root" <<<"$out"; then
  check ok "rules-owner check aborts (rc=$rc)"
else
  check no "rules-owner check aborts (rc=$rc)"
fi

# Missing cmp must not break the success path (renamed away in a copy)
sed 's/type -P cmp /type -P cmp_absent /' "$SCRIPT" >"$SB/ui-nocmp.sh"
chmod +x "$SB/ui-nocmp.sh"
out=$("$SB/ui-nocmp.sh" 2>&1)
rc=$?
if [[ $rc -eq 0 ]] && grep -q "Success!" <<<"$out"; then
  check ok "run succeeds without cmp (rc=$rc)"
else
  check no "run succeeds without cmp (rc=$rc)"
fi

echo "===== TEST 11: zero rules files abort and fail closed ====="
mv "$SB/run/rules.rules" "$SB/run/rules.rules.bak"
mv "$SB/run/rules.d" "$SB/run/rules.d.bak"
mkdir "$SB/run/rules.d"
out=$("$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 1 ]] && grep -q "no rules file found" <<<"$out"; then
  check ok "zero rules files aborts (rc=$rc)"
else
  check no "zero rules files aborts (rc=$rc): $out"
fi
if grep -q "ERROR with iptables!" <<<"$out"; then
  check ok "empty config triggers the lockdown handler"
else
  check no "empty config triggers the lockdown handler"
fi
if python3 - "$SB/run" <<'PYEOF'
import json, sys
v4 = json.load(open(sys.argv[1] + "/state.v4"))
v6 = json.load(open(sys.argv[1] + "/state.v6"))
f4 = v4["tables"]["filter"]
f6 = v6["tables"]["filter"]
for c in ("INPUT", "OUTPUT", "FORWARD"):
    assert v4["policy"]["filter"][c] == "DROP", (4, c, "policy")
    assert v6["policy"]["filter"][c] == "DROP", (6, c, "policy")
    assert f4["UI_" + c] == [], (4, c, "not flushed")
    assert f6["UI_" + c] == [], (6, c, "not flushed")
    # Base chains keep their jump rules (only managed chains are flushed)
    assert f4[c] != [], (4, c, "base chain emptied")
print("PASS: fail closed: managed chains flushed, policies DROP")
PYEOF
then
  :
else
  check no "fail closed: managed chains flushed, policies DROP"
  fail=1
fi
# A drop-in alone (no main file) must be enough
printf 'ui_allow_loopback\n' > "$SB/run/rules.d/10-one.rules"
out=$("$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
  check ok "drop-in without main file runs (rc=$rc)"
else
  check no "drop-in without main file runs (rc=$rc): $out"
fi
rm -f "$SB/run/rules.d/10-one.rules"
# The main file alone (no drop-in directory) must be enough too
mv "$SB/run/rules.rules.bak" "$SB/run/rules.rules"
rmdir "$SB/run/rules.d"
out=$("$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
  check ok "main file without drop-in dir runs (rc=$rc)"
else
  check no "main file without drop-in dir runs (rc=$rc): $out"
fi
# Restore the full config and rebuild a known state for the flush test
mv "$SB/run/rules.d.bak" "$SB/run/rules.d"
out=$("$SCRIPT" 2>&1)
rc=$?
if [[ $rc -eq 0 ]]; then
  check ok "full config restored (rc=$rc)"
else
  check no "full config restored (rc=$rc): $out"
fi

echo "===== TEST 9: flush subcommand ====="
out=$("$SCRIPT" flush 2>&1)
rc=$?
echo "flush rc=$rc out tail:"
echo "$out" | tail -3
if [[ $rc -eq 0 ]] && grep -q "flushed successfully" <<<"$out"; then
  check ok "flush exits 0"
else
  check no "flush exits 0"
fi
if python3 - "$SB/run" <<'PYEOF'; then
import json, sys
v4 = json.load(open(sys.argv[1] + "/state.v4"))
f = v4["tables"]["filter"]
for c in ("UI_INPUT", "UI_OUTPUT", "UI_FORWARD",
          "LOGGING_UI_INPUT", "LOGGING_UI_OUTPUT", "LOGGING_UI_FORWARD"):
    assert f[c] == [], (c, f[c][:1])
assert v4["tables"]["nat"]["UI_PREROUTING"] == []
print("PASS: managed and LOGGING chains all empty after flush")
PYEOF
  :
else
  fail=1
fi

echo
if [[ $fail -eq 0 ]]; then
  echo "ALL SANDBOX TESTS PASSED"
else
  echo "SOME TESTS FAILED"
  exit 1
fi
