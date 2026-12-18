#!/usr/bin/env python3
#
# Author: James Cherti
# URL: https://github.com/jamescherti/update-iptables
# Version: 1.0.3
#
# Description:
# ------------
# Stateful fake iptables/ip6tables/iptables-save/ip6tables-save simulator.
# Usage: fake_iptables.py <v4|v6> <cmd|save> [iptables args...]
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

import json
import os
import sys

BASE_CHAINS = {
    "INPUT",
    "FORWARD",
    "OUTPUT",
    "PREROUTING",
    "POSTROUTING",
}

TABLE_CHAINS_V4 = {
    "filter": ["INPUT", "FORWARD", "OUTPUT"],
    "nat": ["PREROUTING", "OUTPUT", "POSTROUTING"],
    "mangle": ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
}
TABLE_CHAINS_V6 = {
    "filter": ["INPUT", "FORWARD", "OUTPUT"],
    "mangle": ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
}


def die(msg):
    sys.stderr.write("iptables: %s\n" % msg)
    sys.exit(1)


def load(path, proto):
    if os.path.exists(path):
        with open(path) as fh:
            return json.load(fh)
    tables_def = TABLE_CHAINS_V4 if proto == "v4" else TABLE_CHAINS_V6
    st = {"tables": {}, "policy": {}}
    for tname, chains in tables_def.items():
        st["tables"][tname] = {c: [] for c in chains}
        st["policy"][tname] = dict.fromkeys(BASE_CHAINS, "ACCEPT")
    return st


def parse(argv):
    table = "filter"
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "-w":
            i += 2
        elif a == "-t":
            table = argv[i + 1]
            i += 2
        elif a in ("-c", "-n", "-v"):
            i += 1
        elif a[:2] in (
            "-A",
            "-I",
            "-N",
            "-F",
            "-L",
            "-S",
            "-P",
            "-C",
            "-D",
            "-X",
            "-Z",
        ):
            break
        else:
            i += 1
    if i >= len(argv):
        return table, None, []
    return table, argv[i], argv[i + 1 :]


def main():
    proto = sys.argv[1]
    mode = sys.argv[2]
    argv = sys.argv[3:]
    path = os.environ["FAKE_STATE"] + "." + proto

    if mode == "save":
        st = load(path, proto)
        order = [t for t in ("filter", "nat", "mangle") if t in st["tables"]]
        lines = []
        for tname in order:
            lines.append("*" + tname)
            base = [
                c
                for c in TABLE_CHAINS_V4[
                    tname if tname in TABLE_CHAINS_V4 else "filter"
                ]
                if c in st["tables"][tname]
            ]
            user = sorted(c for c in st["tables"][tname] if c not in BASE_CHAINS)
            for chain in base + user:
                pol = st["policy"][tname].get(chain, "ACCEPT")
                lines.append(":%s %s [0:0]" % (chain, pol))
            for chain, rules in st["tables"][tname].items():
                for rule in rules:
                    lines.append("-A %s %s" % (chain, rule))
            lines.append("COMMIT")
        sys.stdout.write("\n".join(lines) + "\n")
        return 0

    st = load(path, proto)
    table, cmd, rest = parse(argv)
    if table not in st["tables"]:
        die("Table `%s' does not exist." % table)

    def exists(chain):
        return chain in st["tables"][table]

    if cmd == "-A":
        chain, rules = rest[0], " ".join(rest[1:])
        if "--force-fail" in rules:
            die("Bad rule in rule specification: %s" % chain)
        st["tables"][table][chain].append(rules)
    elif cmd == "-I":
        # Real syntax: -I CHAIN [rulenum] rule-spec
        chain = rest[0]
        args = rest[1:]
        pos = 1
        if args and args[0].isdigit():
            pos = int(args.pop(0))
        rules = " ".join(args)
        if "--force-fail" in rules:
            die("Bad rule in rule specification: %s" % chain)
        st["tables"][table][chain].insert(pos - 1, rules)
    elif cmd == "-N":
        chain = rest[0]
        if exists(chain):
            die("Chain already exists.")
        st["tables"][table][chain] = []
    elif cmd == "-F":
        if rest and not exists(rest[0]):
            die("No chain with name `%s'." % rest[0])
        if os.environ.get("FAKE_F_FAIL_CHAIN") in rest:
            die("Flush failed.")
        chains = [rest[0]] if rest else list(st["tables"][table])
        for chain in chains:
            st["tables"][table][chain] = []
    elif cmd in ("-L", "-S"):
        if (
            rest
            and rest[0] not in ("-", "")
            and not rest[0].startswith("-")
            and not exists(rest[0])
        ):
            die("No chain with name `%s'." % rest[0])
        chain = rest[0] if rest and not rest[0].startswith("-") else None
        chains = [chain] if chain else list(st["tables"][table])
        for c in chains:
            sys.stdout.write(":%s ACCEPT [0:0]\n" % c)
            for rule in st["tables"][table][c]:
                sys.stdout.write("-A %s %s\n" % (c, rule))
    elif cmd == "-C":
        chain, rules = rest[0], " ".join(rest[1:])
        if rules not in st["tables"][table][chain]:
            return 1
    elif cmd == "-D":
        chain, rules = rest[0], " ".join(rest[1:])
        if rules not in st["tables"][table][chain]:
            return 1
        st["tables"][table][chain].remove(rules)
    elif cmd == "-P":
        chain, target = rest[0], rest[1]
        if (
            "--force-fail" in "".join(rest)
            or os.environ.get("FAKE_POLICY_FAIL") == proto
        ):
            die("Setting policy failed.")
        if not exists(chain):
            die("No chain with name `%s'." % chain)
        st["policy"][table][chain] = target
    elif cmd == "-X":
        chain = rest[0]
        if not exists(chain) or st["tables"][table][chain]:
            die("Delete chain `%s' failed." % chain)
        del st["tables"][table][chain]
    elif cmd == "-Z":
        pass
    else:
        die("Unsupported command: %s" % cmd)

    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(st, fh, indent=1)
    os.replace(tmp, path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
