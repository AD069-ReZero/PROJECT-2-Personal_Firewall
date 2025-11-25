# Personal Firewall (Python)

Lightweight personal firewall that sniffs packets, evaluates rule sets, logs suspicious packets, and can optionally attempt active blocking or sync rules to system iptables (Linux).

Important notes
- On Windows, run as Administrator and install Npcap (https://nmap.org/npcap/).
- On Linux, running as root is required for packet sniffing and iptables changes.

Quick start

1. Create and activate a Python environment (recommended):

```powershell
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

2. Run the firewall (CLI):

```powershell
python run_firewall.py --interface <your-interface> --rules rules.json
```

3. GUI mode:

```powershell
python run_firewall.py --gui
```

Files
- `src/rule_manager.py`: rule engine (load/save JSON rules, match packets)
- `src/logger.py`: structured logging to file
- `src/packet_firewall.py`: core sniffing and enforcement logic using scapy
- `src/gui.py`: simple Tkinter GUI for live monitoring (optional)
- `run_firewall.py`: CLI entrypoint
- `rules.json`: sample rules file
- `iptables_sync.py`: helper script to translate rules into `iptables` commands (Linux-only)

## Code Explanation

This section explains the purpose and main logic in each source file so you can extend or debug the project.

- `src/rule_manager.py`:
	- Purpose: Load, persist, and match rules expressed in JSON.
	- Key class: `RuleManager` — loads `rules.json`, exposes `add_rule`, `remove_rule`, and `list_rules`.
	- Matching helpers:
		- `_match_ip`: supports CIDR via Python's `ipaddress` module and single-IP matching.
		- `_match_port`: supports `null` (any), single port, or a range `[start, end]`.
		- `_match_proto`: matches protocol strings (e.g., `tcp`, `udp`, `icmp`).
	- `match_packet(pkt_info)` accepts a dict with `src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`, `direction` and returns the first matching rule or `None`.

- `src/logger.py`:
	- Purpose: Centralized logging for the firewall.
	- `setup_logger(log_path)` returns a `logging.Logger` configured with a rotating file handler (5 MB, 3 backups).

- `src/packet_firewall.py`:
	- Purpose: Capture packets with Scapy, evaluate rules, log decisions, and perform best-effort active blocking.
	- `Firewall` class:
		- Initializes `RuleManager`, logger, an internal stop `Event`, and `stats` counters.
		- `_pkt_to_info(pkt)`: Converts a Scapy packet into a normalized `pkt_info` dict used by the rule matcher. Fills IPs, ports, and `proto`.
		- `_handle_packet(pkt)`: Called for each sniffed packet. It:
			1. Converts packet to `pkt_info`.
			2. Calls `RuleManager.match_packet()`.
			3. If a rule matches and its `action` is `block`, logs and calls `_enforce_block(pkt)` and increments `blocked`.
			4. Otherwise increments `allowed`.
		- `_enforce_block(pkt)`: Best-effort active mitigation:
			- For TCP: sends a spoofed TCP RST packet to the source (attempting to reset the connection).
			- For UDP: sends an ICMP "port unreachable" back to the source.
			- Note: these are NOT kernel-level drops. They attempt to disrupt flows at the network layer.
		- `start(iface, ...)` uses `scapy.sniff()` with `prn=self._handle_packet`. `stop()` sets the event so sniffing stops.

- `src/gui.py`:
	- Purpose: Simple Tkinter UI for live stats and basic control.
	- `FirewallGUI` provides Start/Stop buttons, a stats label, and a basic listbox for recent summaries.
	- Implementation notes: The GUI uses `start_background()` to avoid blocking the Tk event loop and polls `Firewall.get_stats()` periodically. It is a minimal stub and can be extended to show per-packet details via a thread-safe `queue.Queue()`.

- `run_firewall.py`:
	- Purpose: Command-line entrypoint.
	- Arguments: `--interface/-i`, `--rules/-r`, `--log`, `--gui`, `--dry-run` (the `dry-run` flag is present; enforcement wiring can be toggled in `packet_firewall.py`).
	- Behavior: Instantiates `Firewall` and either runs `start()` in the foreground or launches the GUI.

- `iptables_sync.py`:
	- Purpose: Translate JSON rules to suggested `iptables` commands (Linux-only).
	- Important: It prints suggested commands but does not execute them. Review commands before applying — running `iptables` commands can affect connectivity.

### Packet flow (quick)
1. Scapy captures a packet via `sniff()`.
2. `Firewall._handle_packet()` converts the packet to `pkt_info`.
3. `RuleManager.match_packet(pkt_info)` finds the first matching rule.
4. If matched and `action == "block"`, firewall logs and attempts active mitigation (RST/ICMP). If `allow` or no match, the packet is considered allowed.

### Limitations & Safety
- User-space sniffing cannot reliably drop packets at kernel level. Use system firewalls (`iptables`, Windows Firewall) for robust enforcement.
- Elevated privileges are required for packet sniffing and sending spoofed responses (run as root on Linux or Administrator on Windows with Npcap installed).
- Be careful applying `iptables` automation — a bad rule can lock you out.

If you'd like, I can wire the `--dry-run` flag to disable `_enforce_block`, add unit tests for `RuleManager`, or improve the GUI to show live packet entries. Tell me which next and I'll implement it.
