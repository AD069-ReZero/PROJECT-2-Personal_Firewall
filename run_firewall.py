import argparse
import sys
from src.packet_firewall import Firewall
from src.gui import FirewallGUI


def main():
    parser = argparse.ArgumentParser(description="Personal Firewall")
    parser.add_argument("--interface", "-i", help="Interface to sniff on", default=None)
    parser.add_argument("--rules", "-r", help="Rules file", default="rules.json")
    parser.add_argument("--log", help="Log file path", default="firewall.log")
    parser.add_argument("--gui", action="store_true", help="Run with GUI")
    parser.add_argument("--dry-run", action="store_true", help="Do not attempt active blocking (for testing)")
    args = parser.parse_args()

    fw = Firewall(rules_path=args.rules, logger_path=args.log)
    if args.gui:
        gui = FirewallGUI(fw)
        gui.run()
    else:
        try:
            print("Starting firewall (press Ctrl-C to stop)")
            fw.start(iface=args.interface)
        except KeyboardInterrupt:
            print("Stopping...")
            fw.stop()


if __name__ == "__main__":
    main()
