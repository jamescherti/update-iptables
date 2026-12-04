# update-iptables - A low-level Linux firewall for advanced users
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)

- Author: James Cherti <[https://www.jamescherti.com/](https://www.jamescherti.com/)>
- License: GPL 3.0 or later

The [update-iptables](https://github.com/jamescherti/update-iptables) script implements a firewall for managing network traffic and routing.

It supports a modular configuration model through drop-in scripts located in `/etc/update-iptables.d/`. Each file is a shell script executed sequentially during firewall initialization.

This low-level firewall script is intended for Linux system administrators who require precise control over packet states, network address translation, and custom routing chains. Rules are defined directly through `iptables` without the abstraction layers commonly introduced by modern firewall management tools.

If this low-level firewall proves useful, please support the project by **⭐ starring update-iptables on GitHub**, helping more developers discover it.

## Requirements

- `bash`
- iptables (`iptables`, `ip6tables`, and `iptables-save`)
- Optional: `diff` and `cmp`

## Installation

Install `update-iptables` system-wide with the following commands:

```bash
git clone https://github.com/jamescherti/update-iptables
cd update-iptables
sudo ./install.sh
```

Enable the firewall service at boot:

```bash
sudo systemctl enable update-iptables
```

## Usage

By default, `update-iptables` **blocks all traffic**, including input, output, and forwarding, except for connections on the loopback interface.

### Adding Custom Rules

Custom rules can be added by creating a `.rules` script in the `/etc/update-iptables.d/` directory. Files in this directory are sourced sequentially during firewall initialization, allowing modular and organized rule management.

Create a new file in `/etc/update-iptables.d/` with a descriptive name, ending with `.rules`. For example:

```bash
sudo nano /etc/update-iptables.d/10-my-rules.rules
```

Add your `iptables` commands in the file. For example:

```bash
# Set the default policy of the INPUT, OUTPUT, and FORWARD chains to DROP. This
# establishes a default-deny firewall policy for both IPv4 and IPv6.
ui_set_drop_policy

# Drop any traffic with an INVALID state match and TCP packets with illogical
# flag combinations, such as SYN and FIN or SYN and RST being set
# simultaneously.
ui_drop_invalid

# Accept traffic belonging to already established connections or packets related
# to them. This rule ensures that once a connection has been permitted by a
# specific rule, all subsequent packets for that session are processed quickly
# and efficiently without re-evaluating the entire rule set.
#
# (Add UI_FORWARD if the system is acting as a router, gateway, or host for
# virtual machines and containers, such as Docker, libvirt, that require network
# access.)
ui_allow_established UI_INPUT UI_OUTPUT

# Allow all legitimate internal traffic on the 'lo' interface,
# which is required for local applications and services to communicate.
# This function also drops packets on non-loopback interfaces that spoof loopback
# IP addresses (127.0.0.0/8 and ::1/128) to protect the system from
# external manipulation and network pollution.
ui_allow_loopback

# Accept all incoming ICMP echo requests, also known as pings. Only the first
# packet will count as new, the others will be handled by the RELATED,
# ESTABLISHED rule. Since the computer is not a router, no other ICMP with
# state NEW needs to be allowed.
ui_input_allow_ping

# Permit outbound network traffic for a specific list of local system users.
# (Usernames that do not exist on the host are silently ignored.)
ui_allow_output_users systemd-timesync sockd proxy root alpm

# SSH
iptables -A UI_INPUT -p tcp --dport 22 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT
```

Reload the firewall to apply the new rules:

```bash
sudo systemctl restart update-iptables
```

The new rule will be integrated automatically, respecting the modular structure of the firewall.

### Creating and Linking Custom Chains

The firewall provides helper functions for creating user-defined chains and linking them to existing chains. These helpers support both IPv4 and IPv6.

- `ui_create_ipv4_chain CHAIN`: Create an IPv4 chain if it does not already exist.
- `ui_create_ipv6_chain CHAIN`: Create an IPv6 chain if it does not already exist.
- `ui_create_chain CHAIN`: Create a chain for both IPv4 and IPv6 if it does not already exist.
- `ui_link_ipv4_chain TARGET_CHAIN USER_CHAIN`: Link an IPv4 user-defined chain to a target chain if the jump rule is absent.
- `ui_link_ipv6_chain TARGET_CHAIN USER_CHAIN`: Link an IPv6 user-defined chain to a target chain if the jump rule is absent.
- `ui_link_chain TARGET_CHAIN USER_CHAIN`: Link a user-defined chain for both IPv4 and IPv6 if the jump rules are absent.

The link helpers insert missing jump rules at position 1 of the target chain. Existing matching jump rules are left unchanged.

For example, create a custom chain named `UI_CUSTOM` and link it to `UI_INPUT`:

```bash
# Create the custom chain for IPv4 and IPv6.
ui_create_chain UI_CUSTOM

# Link the custom chain to UI_INPUT for IPv4 and IPv6.
ui_link_chain UI_INPUT UI_CUSTOM

# Flush your custom chain to ensure a clean state
ip46tables -F UI_CUSTOM

# Add custom rules to the chain.
iptables -A UI_CUSTOM -p tcp --dport 8080 -j ACCEPT
ip6tables -A UI_CUSTOM -p tcp --dport 8080 -j ACCEPT
```

The IPv4-specific and IPv6-specific helpers can also be used independently when different rules or configurations are required for each protocol.

These helpers are intended for use in `.rules` scripts and can be combined with direct `iptables` and `ip6tables` commands.

## Features

- **Low-level `iptables` control**: Defines firewall rules directly using `iptables` and `ip6tables` without intermediate management layers.

- **Modular configuration**: Supports drop-in rule scripts located in `/etc/update-iptables.d/`. Files with the `.rules` extension are sourced sequentially, allowing incremental and organized firewall configuration.

- **Stateful firewall rules**: Uses connection tracking (`conntrack`) to manage `NEW`, `ESTABLISHED`, `RELATED`, and `INVALID` packet states.

- **IPv4 and IPv6 support**: Applies rules consistently to both `iptables` and `ip6tables`.

- **Custom rule chains**: Introduces dedicated chains (`UI_INPUT`, `UI_OUTPUT`, `UI_FORWARD`, `UI_PREROUTING`, `UI_POSTROUTING`) to isolate managed rules from system chains. Provides helpers to create and link additional user-defined chains for IPv4 and IPv6.

- **Per-user network policies**: Allows outgoing traffic to be restricted or permitted based on the Unix user ID using the `owner` module.

- **Secure default policy**: Uses restrictive default policies (DROP) until rules are successfully applied.

- **Automatic rule validation and rollback behavior**: In case of failure during execution, all policies are locked down to DROP to avoid leaving the system in an insecure state.

- **Packet logging support**: Optional logging chains record packets passing through firewall chains with rate limiting.

- **Spoofing and malformed packet protection**: Drops packets with invalid connection states, suspicious TCP flag combinations, and spoofed source addresses.

- **Localhost protection rules**: Ensures correct handling of loopback traffic while preventing spoofed loopback packets from external interfaces.

- **Rule diff inspection**: Saves firewall rules before and after execution and optionally displays a diff when changes occur.

- **Verbose execution mode**: Displays executed `iptables` commands when verbose mode is enabled.

- **Safe rule flushing**: Supports cooperative flushing of managed chains or full firewall reset through command-line options.

## License

Copyright (C) 2012-2026 [James Cherti](https://www.jamescherti.com)

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.

This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License along with this program.

## Links

- [update-iptables @GitHub](https://github.com/jamescherti/update-iptables): A low-level Linux Firewall
