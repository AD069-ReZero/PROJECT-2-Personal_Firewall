import threading
import time
from scapy.all import sniff, IP, TCP, UDP, ICMP, send
from typing import Optional
from .rule_manager import RuleManager
from .logger import setup_logger


class Firewall:
    def __init__(self, rules_path: str = "rules.json", logger_path: str = "firewall.log"):
        self.rule_mgr = RuleManager(rules_path)
        self.logger = setup_logger(logger_path)
        self._stop_event = threading.Event()
        self.stats = {"seen": 0, "blocked": 0, "allowed": 0}

    def _pkt_to_info(self, pkt) -> dict:
        info = {
            "src_ip": None,
            "dst_ip": None,
            "src_port": None,
            "dst_port": None,
            "proto": None,
            "direction": "in",
        }
        if IP in pkt:
            ip = pkt[IP]
            info["src_ip"] = ip.src
            info["dst_ip"] = ip.dst
        if TCP in pkt:
            tcp = pkt[TCP]
            info["proto"] = "tcp"
            info["src_port"] = tcp.sport
            info["dst_port"] = tcp.dport
        elif UDP in pkt:
            udp = pkt[UDP]
            info["proto"] = "udp"
            info["src_port"] = udp.sport
            info["dst_port"] = udp.dport
        elif ICMP in pkt:
            info["proto"] = "icmp"
        return info

    def _enforce_block(self, pkt):
        # Best-effort active blocking: send TCP RST or ICMP unreachable
        try:
            if IP in pkt and TCP in pkt:
                ip = pkt[IP]
                tcp = pkt[TCP]
                rst = IP(dst=ip.src, src=ip.dst) / TCP(dport=tcp.sport, sport=tcp.dport, flags="R")
                send(rst, verbose=False)
                return True
            if IP in pkt and UDP in pkt:
                # send ICMP port unreachable
                ip = pkt[IP]
                icmp = IP(dst=ip.src, src=ip.dst) / ICMP(type=3, code=3)
                send(icmp, verbose=False)
                return True
            if IP in pkt and ICMP in pkt:
                return False
        except Exception as e:
            self.logger.warning(f"Enforce error: {e}")
            return False
        return False

    def _handle_packet(self, pkt):
        self.stats["seen"] += 1
        info = self._pkt_to_info(pkt)
        rule = self.rule_mgr.match_packet(info)
        if rule:
            action = rule.get("action", "block")
            if action == "block":
                self.stats["blocked"] += 1
                self.logger.info(f"BLOCKED: {info} by rule {rule.get('id')} {rule.get('comment')}")
                # try active enforcement
                self._enforce_block(pkt)
                return
            else:
                self.stats["allowed"] += 1
                self.logger.info(f"ALLOWED: {info} by rule {rule.get('id')} {rule.get('comment')}")
                return
        # default allow
        self.stats["allowed"] += 1

    def start(self, iface: Optional[str] = None, count: int = 0, filter_expr: Optional[str] = None):
        """Start sniffing in the foreground. Use `stop()` to stop.

        `count=0` means run until interrupted.
        """
        self._stop_event.clear()
        try:
            sniff(iface=iface, prn=self._handle_packet, store=False, stop_filter=lambda x: self._stop_event.is_set(), count=count, filter=filter_expr)
        except PermissionError:
            self.logger.error("Permission denied: you must run this program with elevated privileges")
        except Exception as e:
            self.logger.error(f"sniff error: {e}")

    def start_background(self, iface: Optional[str] = None, count: int = 0, filter_expr: Optional[str] = None):
        t = threading.Thread(target=self.start, args=(iface, count, filter_expr), daemon=True)
        t.start()
        return t

    def stop(self):
        self._stop_event.set()

    def get_stats(self):
        return dict(self.stats)


if __name__ == "__main__":
    print("Run this module via run_firewall.py")
