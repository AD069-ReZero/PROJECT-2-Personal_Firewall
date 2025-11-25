import threading
import queue
import time
import tkinter as tk
from tkinter import ttk
from .packet_firewall import Firewall


class FirewallGUI:
    def __init__(self, firewall: Firewall):
        self.fw = firewall
        self.root = tk.Tk()
        self.root.title("Personal Firewall")
        self.packet_q = queue.Queue()
        self._build_ui()

    def _build_ui(self):
        frm = ttk.Frame(self.root, padding=10)
        frm.pack(fill=tk.BOTH, expand=True)
        self.stats_label = ttk.Label(frm, text="Stats: ")
        self.stats_label.pack(anchor=tk.W)
        self.listbox = tk.Listbox(frm, height=12, width=80)
        self.listbox.pack(fill=tk.BOTH, expand=True)
        btn_frame = ttk.Frame(frm)
        btn_frame.pack(fill=tk.X)
        self.start_btn = ttk.Button(btn_frame, text="Start", command=self.start)
        self.start_btn.pack(side=tk.LEFT)
        self.stop_btn = ttk.Button(btn_frame, text="Stop", command=self.stop)
        self.stop_btn.pack(side=tk.LEFT)

    def start(self):
        self.fw.start_background()
        self.root.after(1000, self._poll)

    def stop(self):
        self.fw.stop()

    def _poll(self):
        stats = self.fw.get_stats()
        self.stats_label.config(text=f"Stats: seen={stats['seen']} blocked={stats['blocked']} allowed={stats['allowed']}")
        # we don't have a real packet queue; simply show last-seen summary
        self.listbox.insert(0, f"{time.ctime()} - seen={stats['seen']} blocked={stats['blocked']}")
        if stats['seen'] < 1 or not self._is_running():
            return
        self.root.after(1000, self._poll)

    def _is_running(self):
        try:
            return not getattr(self.fw, "_stop_event").is_set()
        except Exception:
            return True

    def run(self):
        self.root.mainloop()
