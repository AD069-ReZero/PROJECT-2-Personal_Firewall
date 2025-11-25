"""Translate simple JSON rules into iptables commands (Linux-only).

This script does NOT execute commands by default; it prints suggested `iptables` commands.
Run as root and review before applying.
"""
import json
import shlex


def to_iptables(rule):
    parts = ["iptables", "-A"]
    chain = "INPUT" if rule.get("direction") == "in" else "OUTPUT" if rule.get("direction") == "out" else "FORWARD"
    parts.append(chain)
    proto = rule.get("proto")
    if proto:
        parts += ["-p", proto]
    src = rule.get("src_ip")
    if src:
        parts += ["-s", src]
    dst = rule.get("dst_ip")
    if dst:
        parts += ["-d", dst]
    sport = rule.get("src_port")
    if sport:
        parts += ["--sport", str(sport)]
    dport = rule.get("dst_port")
    if dport:
        parts += ["--dport", str(dport)]
    action = rule.get("action", "block")
    if action == "block":
        parts += ["-j", "DROP"]
    else:
        parts += ["-j", "ACCEPT"]
    return " ".join(shlex.quote(p) for p in parts)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("rules", nargs='?', default='rules.json')
    args = parser.parse_args()
    with open(args.rules) as f:
        rules = json.load(f)
    for r in rules:
        print(to_iptables(r))
