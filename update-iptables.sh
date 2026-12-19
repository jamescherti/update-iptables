#!/usr/bin/env bash
# update-iptables - A low level Linux firewall
#
# Author: James Cherti
# URL: https://github.com/jamescherti/update-iptables
# Version: 1.0.3
#
# Description:
# ------------
# The update-iptables script provides a bash script for managing network traffic
# and routing.
#
# For system administrators who require absolute control over packet states,
# network address translation, and custom routing chains, this script defines
# rules without the opaque abstraction layers of modern firewall managers.
#
# It allows you to build a modular firewall by integrating drop-in configuration
# files while maintaining exact visibility into how every packet traverses the
# kernel network stack.
#
# Rules can be loaded from:
#   - /etc/update-iptables.rules
#   - Any '*.rules' file in the directory: /etc/update-iptables.d/
#
# Requirements:
# -------------
# - iptables (which includes: iptables, ip6tables, iptables-save,
#   ip6tables-save)
# - Optional: diff and cmp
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

# shellcheck disable=SC1091
set -euf -o pipefail

_UI_FIRST_SUCCESSFUL_RUN_FILE="/run/update-iptables.first-run"
_UI_IPTABLES_FILE_BEFORE="/etc/.update-iptables-rules-v4.before"
_UI_IPTABLES_FILE_AFTER="/etc/.update-iptables-rules-v4.after"

_UI_UPDATE_IPTABLES_CFG_FILE="/etc/update-iptables.rules"
_UI_UPDATE_IPTABLES_RULES_CFG_DIR="/etc/update-iptables.d"

_UI_VERBOSE=1
_UI_IPV6_ENABLED=0
_UI_RULES_LOADED=0

# Create an iptables chain if it does not already exist.
#
# Arguments:
#   $1: Name of the iptables chain.
# shellcheck disable=SC2317
# shellcheck disable=SC2329
ui_create_ipv4_chain() {
  local chain="$1"

  if ! iptables -S "$chain" &>/dev/null; then
    iptables -N "$chain"
  fi
}

# Create an ip6tables chain if it does not already exist.
#
# Arguments:
#   $1: Name of the chain.
# shellcheck disable=SC2317
# shellcheck disable=SC2329
ui_create_ipv6_chain() {
  local chain="$1"

  if ! ip6tables -S "$chain" &>/dev/null; then
    ip6tables -N "$chain"
  fi
}

# Create an iptables chain for IPv4 and IPv6 if it does not already exist.
#
# Arguments:
#   $1: Name of the chain.
# shellcheck disable=SC2317
# shellcheck disable=SC2329
ui_create_chain() {
  local chain="$1"
  local status=0

  ui_create_ipv4_chain "$chain" || status=1
  ui_create_ipv6_chain "$chain" || status=1

  return "$status"
}

# Link a user-defined chain to another chain if the jump rule is absent.
# Insert the rule at the top of the target chain.
#
# Arguments:
#   $1: Name of the target chain.
#   $2: Name of the user-defined chain.
# shellcheck disable=SC2317
# shellcheck disable=SC2329
ui_link_ipv4_chain() {
  local target_chain="$1"
  local user_chain="$2"

  if ! iptables -C "$target_chain" -j "$user_chain" &>/dev/null; then
    iptables -I "$target_chain" 1 -j "$user_chain"
  fi
}

# Link a user-defined chain to another chain if the jump rule is absent.
# Insert the rule at the top of the target chain.
#
# Arguments:
#   $1: Name of the target chain.
#   $2: Name of the user-defined chain.
# shellcheck disable=SC2317
# shellcheck disable=SC2329
ui_link_ipv6_chain() {
  local target_chain="$1"
  local user_chain="$2"

  if ! ip6tables -C "$target_chain" -j "$user_chain" &>/dev/null; then
    ip6tables -I "$target_chain" 1 -j "$user_chain"
  fi
}

# Link a user-defined chain to another chain for IPv4 and IPv6.
# Insert each jump rule at the top of the target chain if absent.
#
# Arguments:
#   $1: Name of the target chain.
#   $2: Name of the user-defined chain.
# shellcheck disable=SC2317
# shellcheck disable=SC2329
ui_link_chain() {
  local target_chain="$1"
  local user_chain="$2"

  ui_link_ipv4_chain "$target_chain" "$user_chain" || return
  ui_link_ipv6_chain "$target_chain" "$user_chain"
}

# Set the default policy of the INPUT, OUTPUT, and FORWARD chains to DROP. This
# establishes a default-deny firewall policy for both IPv4 and IPv6.
# shellcheck disable=SC2317
# shellcheck disable=SC2329
ui_set_drop_policy() {
  ip46tables -P FORWARD DROP
  ip46tables -P INPUT DROP
  ip46tables -P OUTPUT DROP
}

#
# Allow essential ICMPv6 types for proper IPv6 operation (Neighbor Discovery,
# Router Solicitation, MTU discovery). Without this, IPv6 connectivity will fail.
#
# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_ipv6_ndp() {
  # TODO For stricter security, the next step is restricting these allowances to
  # the appropriate interfaces, rather than deleting additional message types.
  # Some directions can be narrowed for a host that never acts as a router, but
  # that requires confirming its role.

  # Multicast Listener Discovery (MLD) - enforce HL 1
  ip6tables -A UI_INPUT -p ipv6-icmp -m hl --hl-eq 1 --icmpv6-type 130 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp -m hl --hl-eq 1 --icmpv6-type 131 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp -m hl --hl-eq 1 --icmpv6-type 132 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp -m hl --hl-eq 1 --icmpv6-type 143 -j ACCEPT

  # Neighbor Discovery Protocol (NDP) - enforce HL 255
  ip6tables -A UI_INPUT -p ipv6-icmp -m hl --hl-eq 255 --icmpv6-type 133 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp -m hl --hl-eq 255 --icmpv6-type 134 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp -m hl --hl-eq 255 --icmpv6-type 135 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp -m hl --hl-eq 255 --icmpv6-type 136 -j ACCEPT

  # Routing and Error Messages
  ip6tables -A UI_INPUT -p ipv6-icmp --icmpv6-type 1 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp --icmpv6-type 2 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp --icmpv6-type 3 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp --icmpv6-type 4 -j ACCEPT

  # Ping (Echo Request and Reply)
  ip6tables -A UI_INPUT -p ipv6-icmp --icmpv6-type 128 -j ACCEPT
  ip6tables -A UI_INPUT -p ipv6-icmp --icmpv6-type 129 -j ACCEPT

  # Allow local-link MLD outbound - enforce HL 1
  ip6tables -A UI_OUTPUT -p ipv6-icmp -m hl --hl-eq 1 --icmpv6-type 130 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp -m hl --hl-eq 1 --icmpv6-type 131 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp -m hl --hl-eq 1 --icmpv6-type 132 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp -m hl --hl-eq 1 --icmpv6-type 143 -j ACCEPT

  # Allow local-link NDP outbound - enforce HL 255
  ip6tables -A UI_OUTPUT -p ipv6-icmp -m hl --hl-eq 255 --icmpv6-type 133 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp -m hl --hl-eq 255 --icmpv6-type 134 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp -m hl --hl-eq 255 --icmpv6-type 135 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp -m hl --hl-eq 255 --icmpv6-type 136 -j ACCEPT

  # Allow outbound PMTUD and Error messages, capped payload
  ip6tables -A UI_OUTPUT -p ipv6-icmp --icmpv6-type 1 -m length --length 0:1280 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp --icmpv6-type 2 -m length --length 0:1280 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp --icmpv6-type 3 -m length --length 0:1280 -j ACCEPT
  ip6tables -A UI_OUTPUT -p ipv6-icmp --icmpv6-type 4 -m length --length 0:1280 -j ACCEPT
}

# Accept traffic belonging to already established connections or packets related
# to them. This rule ensures that once a connection has been permitted by a
# specific rule, all subsequent packets for that session are processed quickly
# and efficiently without re-evaluating the entire rule set.
# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_established() {
  if [[ $# -eq 0 ]]; then
    ip46tables \
      -A UI_FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip46tables \
      -A UI_INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip46tables \
      -A UI_OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  else
    local chain
    for chain in "$@"; do
      ip46tables \
        -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    done
  fi
}

# Allow all legitimate internal traffic on the 'lo' interface, which is required
# for local applications and services to communicate. This function also drops
# packets on non-loopback interfaces that spoof loopback IP addresses
# (127.0.0.0/8 and ::1/128) to protect the system from external manipulation and
# network pollution.
_UI_LOOPBACK_INPUT_DONE=0
# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_input_loopback() {
  if [[ $_UI_LOOPBACK_INPUT_DONE -eq 0 ]]; then
    _UI_LOOPBACK_INPUT_DONE=1
    # ANTI-SPOOFING: Drop packets claiming to be loopback from outside If a
    # packet claims to be from the loopback subnet/address, but it arrived on
    # any interface other than 'lo', drop it immediately.
    iptables -A UI_INPUT -s 127.0.0.0/8 ! -i lo -j DROP
    ip6tables -A UI_INPUT -s ::1/128 ! -i lo -j DROP

    # ACCEPT: LOOPBACK INPUT
    # Accept traffic from the "loopback" interface.
    ip46tables -A UI_INPUT -i lo -j ACCEPT
  fi
}

# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_loopback_input() {
  echo "Warning: Deprecated: ui_allow_loopback_input" >&2
  ui_allow_input_loopback "$@"
}

_UI_LOOPBACK_OUTPUT_DONE=0
# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_output_loopback() {
  if [[ $_UI_LOOPBACK_OUTPUT_DONE -eq 0 ]]; then
    _UI_LOOPBACK_OUTPUT_DONE=1

    # ANTI-POLLUTION: Prevent loopback traffic from leaving the machine This
    # prevents accidentally routing packets destined for loopback out into the
    # physical network, preventing routing loops.
    iptables -A UI_OUTPUT -d 127.0.0.0/8 ! -o lo -j DROP
    ip6tables -A UI_OUTPUT -d ::1/128 ! -o lo -j DROP

    # ACCEPT: LOOPBACK OUTPUT
    # Accept traffic to the "loopback" interface.
    ip46tables -A UI_OUTPUT -o lo -j ACCEPT
  fi
}

# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_loopback_output() {
  echo "Warning: Deprecated: ui_allow_loopback_output" >&2
  ui_allow_output_loopback "$@"
}

# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_loopback() {
  ui_allow_input_loopback
  ui_allow_output_loopback
}

# ACCEPT: LOOPBACK OUTPUT FOR SPECIFIC USERS
# Accept traffic to the "loopback" interface only if the user exists,
# and drop loopback traffic for all other users.
# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_output_users_loopback() {
  local user
  ui_allow_input_loopback
  for user in "$@"; do
    if id "$user" &>/dev/null; then
      iptables -A UI_OUTPUT -o lo -m owner --uid-owner "$user" -j ACCEPT
      ip6tables -A UI_OUTPUT -o lo -m owner --uid-owner "$user" -j ACCEPT
    fi
  done
}

# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_users_output_loopback() {
  echo "Warning: Deprecated: ui_allow_users_output_loopback" >&2
  ui_allow_output_users_loopback "$@"
}

#
# Accept all incoming ICMP echo requests, also known as pings. Only the first
# packet will count as new, the others will be handled by the RELATED,
# ESTABLISHED rule. Since the computer is not a router, no other ICMP with
# state NEW needs to be allowed.
#
# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_input_allow_ping() {
  iptables -I UI_INPUT -p icmp --icmp-type echo-request \
    -m limit --limit 2/sec --limit-burst 5 \
    -m comment --comment "Accept IPv4 ping" -j ACCEPT

  ip6tables -I UI_INPUT -p ipv6-icmp --icmpv6-type echo-request \
    -m limit --limit 2/sec --limit-burst 5 \
    -m comment --comment "Accept IPv6 ping" -j ACCEPT
}

# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_ping() {
  echo "Warning: Deprecated: ui_allow_ping" >&2
  ui_input_allow_ping
}

#
# Permit outbound network traffic for a specific list of local system users. The
# function iterates through the provided usernames, verifies their existence on
# the system, and appends rules to the UI_OUTPUT chain using the 'owner' module
# to match traffic by UID.
#
# Usernames that do not exist on the host are silently ignored.
#
# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_output_users() {
  local cur_user
  for cur_user in "$@"; do
    if id "$cur_user" &>/dev/null; then
      iptables -A UI_OUTPUT -m owner --uid-owner "$cur_user" -j ACCEPT
      ip6tables -A UI_OUTPUT -m owner --uid-owner "$cur_user" -j ACCEPT
    fi
  done
}

# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_allow_users_output() {
  echo "Warning: Deprecated: ui_allow_users_output" >&2
  ui_allow_output_users "$@"
}

# This function establishes defensive firewall rules to drop malformed, spoofed,
# and invalid network packets.
#
# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_drop_invalid() {
  local mode

  # Drop any traffic with an "INVALID" state match.
  for mode in UI_INPUT UI_FORWARD UI_OUTPUT; do
    ip46tables -I "$mode" -m conntrack --ctstate INVALID -m comment \
      --comment "DROP invalid" -j DROP
  done

  # This section identifies and drops TCP packets with illogical flag
  # combinations, such as SYN and FIN or SYN and RST being set simultaneously.
  # Since these combinations are physically impossible in legitimate network
  # communication, they are often used by attackers to probe network stacks for
  # vulnerabilities or bypass security filters. Dropping them prevents potential
  # exploitation of unusual OS behaviors when handling malformed packets.
  ip46tables -I UI_INPUT -p tcp -m tcp --tcp-flags SYN,FIN SYN,FIN -j DROP
  ip46tables -I UI_INPUT -p tcp -m tcp --tcp-flags SYN,RST SYN,RST -j DROP
}

iptables() {
  if [[ $_UI_VERBOSE -eq 1 ]]; then
    echo "[CMD] $*"
  fi

  # -w: Add automatic xtables lock waiting.
  command "$IPTABLES_CMD" -w 5 "$@" || return "$?"

  return 0
}

ip6tables() {
  if [[ $_UI_IPV6_ENABLED -eq 0 ]]; then
    return 0
  fi

  if [[ $_UI_VERBOSE -eq 1 ]]; then
    echo "[CMD] $*"
  fi

  # -w: Add automatic xtables lock waiting.
  command "$IP6TABLES_CMD" -w 5 "$@" || return "$?"

  return 0
}

# Called indirectly from the sourced rules files, so ShellCheck cannot see
# the calls.
# shellcheck disable=SC2317
# shellcheck disable=SC2329
ip46tables() {
  iptables "$@"
  ip6tables "$@"
}

# shellcheck disable=SC2329
# shellcheck disable=SC2317
_ui_error_handler() {
  local errno="$?"
  echo "Error: ${BASH_SOURCE[1]:-${BASH_SOURCE[0]}}:${BASH_LINENO[0]}" \
    "(${BASH_COMMAND} exited with status $errno)" >&2
  exit "${errno}"
}

_UI_FIRST_TITLE=1
_ui_log_title() {
  if [[ $_UI_FIRST_TITLE -ne 0 ]]; then
    _UI_FIRST_TITLE=0
  else
    echo
  fi

  echo '========================================================='
  echo "$@"
  echo '========================================================='
}

_UI_ATEXIT_DONE=0
_ui_atexit() {
  local errno="$?"

  trap - EXIT

  if [[ $_UI_ATEXIT_DONE -eq 0 ]]; then
    _UI_ATEXIT_DONE=1
    _ui_log_title 'ATEXIT'

    if [[ $errno -eq 0 ]]; then
      touch "$_UI_FIRST_SUCCESSFUL_RUN_FILE"
    fi

    if [[ $errno -ne 0 ]]; then
      echo >&2
      echo "ERROR with iptables!" >&2
      echo "[INFO] Locking down policies to DROP due to failure." >&2

      # Attempt every policy lockdown so that all errors are displayed,
      # then fail the run with exit code 1 if any lockdown call failed.
      local policy
      local lockdown_error=0
      for policy in FORWARD INPUT OUTPUT; do
        iptables -P "$policy" DROP || {
          echo "Warning: failed to set IPv4 $policy policy to DROP." >&2
          lockdown_error=1
        }
        ip6tables -P "$policy" DROP || {
          echo "Warning: failed to set IPv6 $policy policy to DROP." >&2
          lockdown_error=1
        }
      done

      if [[ $lockdown_error -ne 0 ]]; then
        errno=1
      fi
    else
      if [[ -n "$_UI_IPTABLES_FILE_AFTER" ]]; then
        echo "[SAVE] Rules saved to: $_UI_IPTABLES_FILE_AFTER"
        touch "$_UI_IPTABLES_FILE_AFTER"
        chmod 600 "$_UI_IPTABLES_FILE_AFTER"

        echo >"$_UI_IPTABLES_FILE_AFTER"
        if type -P iptables-save &>/dev/null; then
          iptables-save >>"$_UI_IPTABLES_FILE_AFTER"
        fi

        if type -P ip6tables-save &>/dev/null; then
          ip6tables-save >>"$_UI_IPTABLES_FILE_AFTER"
        fi
      fi

      if [[ -n "$_UI_IPTABLES_FILE_BEFORE" ]]; then
        # cmp is optional: skip the comparison when it is unavailable
        if type -P cmp &>/dev/null \
          && cmp -s "$_UI_IPTABLES_FILE_AFTER" "$_UI_IPTABLES_FILE_BEFORE"; then
          echo "[INFO] Nothing has changed."
        elif type -P diff &>/dev/null \
          && [[ -n "$_UI_IPTABLES_FILE_AFTER" ]]; then
          if [[ -f "$_UI_IPTABLES_FILE_AFTER" ]] \
            && [[ -f "$_UI_IPTABLES_FILE_BEFORE" ]]; then
            echo "Diff:"
            echo "-------------------------------------------------------------"
            # diff exits with 1 when the files differ; an exit code above
            # 1 is a genuine error and must not be ignored.
            diff --color=auto -rupN \
              "$_UI_IPTABLES_FILE_BEFORE" "$_UI_IPTABLES_FILE_AFTER" \
              || [[ $? -eq 1 ]]
            echo "-------------------------------------------------------------"
          fi
        fi
      fi

      echo
      echo "Success!"
    fi
  fi

  exit "$errno"
}

# shellcheck disable=SC2329
# shellcheck disable=SC2317
ui_enable_logging() {
  local item

  for item in UI_INPUT UI_OUTPUT UI_FORWARD; do
    # Create the logging chain if absent (checked per protocol so that a
    # chain present in only one of them does not break the other), then
    # flush it
    if ! iptables -S "LOGGING_$item" &>/dev/null; then
      iptables -N "LOGGING_$item"
    fi
    if ! ip6tables -S "LOGGING_$item" &>/dev/null; then
      ip6tables -N "LOGGING_$item"
    fi
    ip46tables -F "LOGGING_$item"

    # Append the logging chain to the end of the main chain
    iptables -C "$item" -j "LOGGING_$item" 2>/dev/null \
      || iptables -A "$item" -j "LOGGING_$item"
    ip6tables -C "$item" -j "LOGGING_$item" 2>/dev/null \
      || ip6tables -A "$item" -j "LOGGING_$item"

    local opts
    opts=(-m limit --limit 10/min --limit-burst 20
      -j LOG --log-level 4
      --log-uid --log-tcp-sequence --log-tcp-options --log-ip-options)

    # Log the packet, then return to let standard routing handle it
    # cooperatively
    #
    # --log-uid: This records the numeric user ID of the process that generated
    # the packet. This is significant for the OUTPUT chain to identify exactly
    # which local user or service is attempting to send traffic.
    #
    # --log-tcp-sequence: This logs the TCP sequence numbers. It is helpful for
    # debugging connection issues or analyzing potential session hijacking
    # attempts.
    #
    # --log-tcp-options: This logs the options from the TCP header, which can
    # help diagnose performance issues related to window scaling or Selective
    # Acknowledgments (SACK).
    #
    # --log-ip-options: This records any options set in the IP header, which is
    # useful for detecting source routing or other unusual network
    # configurations.
    iptables -A "LOGGING_$item" "${opts[@]}" --log-prefix "[UI IPv4 $item] "
    ip6tables -A "LOGGING_$item" "${opts[@]}" --log-prefix "[UI IPv6 $item] "

    ip46tables -A "LOGGING_$item" -j RETURN
  done
}

# Rules files are executed by the shell with root privileges, so they must
# be owned by the effective user (root). Otherwise, an unprivileged user
# could inject arbitrary commands into the firewall configuration.
#
# Arguments:
#   $1: Path of the rules file or directory to verify.
_ui_check_rules_owner() {
  local path="$1"

  if [[ ! -O "$path" ]]; then
    echo "Error: not owned by root, refusing: $path" >&2
    exit 1
  fi
}

_ui_source_all_update_iptables_files() {
  local directory="$_UI_UPDATE_IPTABLES_RULES_CFG_DIR"
  local file

  if [[ -d "$directory" ]]; then
    _ui_check_rules_owner "$directory"

    while IFS= read -r -d '' file; do
      _ui_check_rules_owner "$file"
      if [[ -r "$file" ]]; then
        _UI_RULES_LOADED=1
        _ui_log_title "[RULES] $file"
        # shellcheck disable=SC1090
        source "$file"
      else
        echo "Error: cannot read rules file, refusing: $file" >&2
        exit 1
      fi
    done < <(find "$directory" -name '*.rules' -type f -print0 | sort -z)
  else
    echo "Directory $directory does not exist."
  fi
}

_ui_parse_args() {
  OPTIND=1
  while getopts ":hv" opt; do
    case ${opt} in
    v)
      _UI_VERBOSE=1
      ;;
    h)
      {
        echo "Usage: $0 [-h] [-v] [flush]"
        echo
        echo "-v    Display the iptables commands being executed (default)"
        echo "-h    Show this help message and exit"
      } >&2
      exit 0
      ;;
    \?)
      echo "Invalid option: -$OPTARG" >&2
      exit 1
      ;;
    :)
      echo "Invalid option: -$OPTARG requires an argument" >&2
      exit 1
      ;;
    esac
  done
}

# Flush the given chain in the given table, or create the chain if it does
# not already exist.
#
# Arguments:
#   $1: iptables wrapper command ("iptables" or "ip6tables").
#   $2: Table name.
#   $3: Chain name.
_ui_flush_or_create_chain() {
  local cmd="$1"
  local table="$2"
  local chain="$3"

  if "$cmd" -t "$table" -L "$chain" -n &>/dev/null; then
    "$cmd" -t "$table" -F "$chain"
  else
    "$cmd" -t "$table" -N "$chain"
  fi
}

_ui_init() {
  local chain

  if [[ -f /proc/net/if_inet6 ]]; then
    _UI_IPV6_ENABLED=1
  fi

  if ((EUID != 0)); then
    echo "Error: You need root privileges to run this script." >&2
    exit 1
  fi

  IPTABLES_CMD=$(type -P iptables)
  IP6TABLES_CMD=$(type -P ip6tables)

  if [[ -z "$IPTABLES_CMD" ]] || [[ -z "$IP6TABLES_CMD" ]]; then
    echo "Error: iptables or ip6tables command not found in PATH." >&2
    exit 1
  fi

  _ui_parse_args "$@"
  shift $((OPTIND - 1))

  trap "_ui_error_handler" ERR
  set -o errtrace

  if [[ $# -gt 0 ]] && [[ $1 == "flush" ]]; then
    # flush (delete) only managed chains cooperatively
    for chain in UI_INPUT UI_OUTPUT UI_FORWARD UI_PREROUTING UI_POSTROUTING; do
      if iptables -L "$chain" -n &>/dev/null; then
        iptables -F "$chain"
      fi
      if iptables -t nat -L "$chain" -n &>/dev/null; then
        iptables -t nat -F "$chain"
      fi
      if ip6tables -L "$chain" -n &>/dev/null; then
        ip6tables -F "$chain"
      fi
      if ip6tables -t nat -L "$chain" -n &>/dev/null; then
        ip6tables -t nat -F "$chain"
      fi
    done

    # Flush the logging chains installed by ui_enable_logging as well
    for chain in LOGGING_UI_INPUT LOGGING_UI_OUTPUT LOGGING_UI_FORWARD; do
      if iptables -L "$chain" -n &>/dev/null; then
        iptables -F "$chain"
      fi
      if ip6tables -L "$chain" -n &>/dev/null; then
        ip6tables -F "$chain"
      fi
    done

    echo "Success: iptables custom rules flushed successfully."
    exit 0
  fi

  if [[ $_UI_IPTABLES_FILE_BEFORE != "" ]]; then
    touch "$_UI_IPTABLES_FILE_BEFORE"
    chmod 600 "$_UI_IPTABLES_FILE_BEFORE"
    echo >"$_UI_IPTABLES_FILE_BEFORE"
    if type -P iptables-save &>/dev/null; then
      iptables-save >>"$_UI_IPTABLES_FILE_BEFORE"
    fi

    if type -P ip6tables-save &>/dev/null; then
      ip6tables-save >>"$_UI_IPTABLES_FILE_BEFORE"
    fi
  fi

  trap _ui_atexit EXIT
  trap 'exit 129' HUP
  trap 'exit 130' INT
  trap 'exit 131' QUIT
  trap 'exit 134' ABRT
  trap 'exit 143' TERM

  # Reset iptables chains
  #
  # NOTE: -n: prevents iptables from hanging on reverse DNS lookups (missing the
  # -n flag). This will freeze your terminal if the network is down.
  for chain in UI_INPUT UI_OUTPUT UI_FORWARD; do
    _ui_log_title "FLUSH CHAIN: $chain"
    if iptables -L "$chain" -n &>/dev/null; then
      iptables -F "$chain"
      if iptables -t nat -L "$chain" -n &>/dev/null; then
        iptables -t nat -F "$chain"
      fi

      if iptables -t mangle -L "$chain" -n &>/dev/null; then
        iptables -t mangle -F "$chain"
      fi
    else
      iptables -N "$chain"
    fi

    _ui_log_title "FLUSH IPv6 CHAIN: $chain"
    if ip6tables -L "$chain" -n &>/dev/null; then
      ip6tables -F "$chain"
      if ip6tables -t nat -L "$chain" -n &>/dev/null; then
        ip6tables -t nat -F "$chain"
      fi

      if ip6tables -t mangle -L "$chain" -n &>/dev/null; then
        ip6tables -t mangle -F "$chain"
      fi
    else
      ip6tables -N "$chain"
    fi
  done

  # Create the nat chains; flush them when they already exist
  for chain in UI_PREROUTING UI_POSTROUTING UI_OUTPUT; do
    _ui_flush_or_create_chain iptables nat "$chain"
  done

  if ip6tables -t nat -L -n &>/dev/null; then
    for chain in UI_PREROUTING UI_POSTROUTING UI_OUTPUT; do
      _ui_flush_or_create_chain ip6tables nat "$chain"
    done
  fi

  # Attach chains
  if ! iptables -C OUTPUT -j UI_OUTPUT 2>/dev/null; then
    iptables -I OUTPUT 1 -j UI_OUTPUT
  fi
  if ! iptables -C INPUT -j UI_INPUT 2>/dev/null; then
    iptables -I INPUT 1 -j UI_INPUT
  fi
  if ! ip6tables -C OUTPUT -j UI_OUTPUT 2>/dev/null; then
    ip6tables -I OUTPUT 1 -j UI_OUTPUT
  fi
  if ! ip6tables -C INPUT -j UI_INPUT 2>/dev/null; then
    ip6tables -I INPUT 1 -j UI_INPUT
  fi

  # Add my postrouting to postrouting
  if ! iptables -t nat -C POSTROUTING -j UI_POSTROUTING 2>/dev/null; then
    iptables -t nat -I POSTROUTING 1 -j UI_POSTROUTING
  fi

  # Add my prerouting to prerouting
  if ip6tables -t nat -L -n &>/dev/null; then
    if ! ip6tables -t nat -C PREROUTING -j UI_PREROUTING 2>/dev/null; then
      ip6tables -t nat -I PREROUTING 1 -j UI_PREROUTING
    fi

    if ! ip6tables -t nat -C POSTROUTING -j UI_POSTROUTING 2>/dev/null; then
      ip6tables -t nat -I POSTROUTING 1 -j UI_POSTROUTING
    fi

    if ! ip6tables -t nat -C OUTPUT -j UI_OUTPUT 2>/dev/null; then
      ip6tables -t nat -I OUTPUT 1 -j UI_OUTPUT
    fi
  fi

  if ! iptables -t nat -C PREROUTING -j UI_PREROUTING 2>/dev/null; then
    iptables -t nat -I PREROUTING 1 -j UI_PREROUTING
  fi

  if ! iptables -t nat -C OUTPUT -j UI_OUTPUT 2>/dev/null; then
    iptables -t nat -I OUTPUT 1 -j UI_OUTPUT
  fi

  if ! iptables -C FORWARD -j UI_FORWARD 2>/dev/null; then
    iptables -I FORWARD 1 -j UI_FORWARD
  fi

  if ! ip6tables -C FORWARD -j UI_FORWARD 2>/dev/null; then
    ip6tables -I FORWARD 1 -j UI_FORWARD
  fi
}

_ui_main() {
  _ui_init "$@"

  # CUSTOM RULES
  if [[ -f "$_UI_UPDATE_IPTABLES_CFG_FILE" ]]; then
    _ui_check_rules_owner "$_UI_UPDATE_IPTABLES_CFG_FILE"
    _UI_RULES_LOADED=1
    _ui_log_title "[RULES] $_UI_UPDATE_IPTABLES_CFG_FILE"
    # shellcheck disable=SC1090
    source "$_UI_UPDATE_IPTABLES_CFG_FILE"
  fi
  _ui_source_all_update_iptables_files

  # No main file and no drop-in is a misconfiguration, not an intentional
  # empty firewall. Fail closed: _ui_atexit locks the policies to DROP.
  if [[ $_UI_RULES_LOADED -eq 0 ]]; then
    {
      echo "Error: no rules file found: neither" \
        "$_UI_UPDATE_IPTABLES_CFG_FILE nor any *.rules in" \
        "$_UI_UPDATE_IPTABLES_RULES_CFG_DIR."
      echo "Refusing to apply an empty firewall; no rules are installed and" \
        "the default policies are locked to DROP."
    } >&2
    exit 1
  fi

  _ui_atexit
}

# MAIN
_ui_main "$@"
