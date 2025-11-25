import json
import ipaddress
from typing import List, Dict, Optional


class RuleManager:
    """Load/save/manage rules stored in a JSON file.

    Rule format example:
    {
        "id": 1,
        "action": "block",            # or "allow"
        "proto": "tcp",              # or "udp", "icmp", or null for any
        "src_ip": "0.0.0.0/0",       # CIDR or single IP or null for any
        "dst_ip": null,
        "src_port": null,              # integer or [start,end] or null
        "dst_port": 80,
        "direction": "in",           # "in", "out", or "both"
        "comment": "optional"
    }
    """

    def __init__(self, rules_path: str = "rules.json"):
        self.rules_path = rules_path
        self.rules: List[Dict] = []
        self.load()

    def load(self):
        try:
            with open(self.rules_path, "r", encoding="utf-8") as f:
                self.rules = json.load(f)
        except FileNotFoundError:
            self.rules = []
        except Exception:
            self.rules = []

    def save(self):
        with open(self.rules_path, "w", encoding="utf-8") as f:
            json.dump(self.rules, f, indent=2)

    def add_rule(self, rule: Dict):
        rule_id = max((r.get("id", 0) for r in self.rules), default=0) + 1
        rule["id"] = rule_id
        self.rules.append(rule)
        self.save()
        return rule_id

    def remove_rule(self, rule_id: int):
        self.rules = [r for r in self.rules if r.get("id") != rule_id]
        self.save()

    def list_rules(self) -> List[Dict]:
        return self.rules

    def _match_ip(self, ip_rule: Optional[str], ip_value: Optional[str]) -> bool:
        if ip_rule is None:
            return True
        if ip_value is None:
            return False
        try:
            # support CIDR and single IP
            net = ipaddress.ip_network(ip_rule, strict=False)
            return ipaddress.ip_address(ip_value) in net
        except Exception:
            # fallback equality
            return ip_rule == ip_value

    def _match_port(self, port_rule, port_value) -> bool:
        if port_rule is None:
            return True
        if port_value is None:
            return False
        if isinstance(port_rule, list) and len(port_rule) == 2:
            return port_rule[0] <= port_value <= port_rule[1]
        try:
            return int(port_rule) == int(port_value)
        except Exception:
            return False

    def _match_proto(self, proto_rule: Optional[str], proto_value: Optional[str]) -> bool:
        if proto_rule is None:
            return True
        if proto_value is None:
            return False
        return proto_rule.lower() == proto_value.lower()

    def match_packet(self, pkt_info: Dict) -> Optional[Dict]:
        """Return the matching rule dict if any, else None.

        pkt_info expected keys: src_ip, dst_ip, src_port, dst_port, proto, direction
        """
        for rule in self.rules:
            # basic checks
            if not self._match_proto(rule.get("proto"), pkt_info.get("proto")):
                continue
            if not self._match_ip(rule.get("src_ip"), pkt_info.get("src_ip")):
                continue
            if not self._match_ip(rule.get("dst_ip"), pkt_info.get("dst_ip")):
                continue
            if not self._match_port(rule.get("src_port"), pkt_info.get("src_port")):
                continue
            if not self._match_port(rule.get("dst_port"), pkt_info.get("dst_port")):
                continue
            dir_rule = rule.get("direction", "both")
            pkt_dir = pkt_info.get("direction", "in")
            if dir_rule not in ("both", pkt_dir):
                continue
            # matched
            return rule
        return None
