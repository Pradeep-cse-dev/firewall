"""
modules/traffic_monitor.py
--------------------------
Traffic Monitoring & Packet Inspection page.

Allows users to enter:
- Source IP Address
- Destination IP Address
- Destination Port Number
- Protocol (TCP/UDP)

Clicking "CHECK TRAFFIC" validates the input, checks the firewall state,
evaluates the packet against SQLite rules, logs the attempt, and displays
a clear ALLOWED / BLOCKED / INACTIVE decision with detailed reasoning.
"""

from tkinter import messagebox
from typing import Callable, List

import customtkinter as ctk

from firewall_engine import EvaluationResult, FirewallEngine
from theme import COLORS, font


QUICK_PRESETS = [
    ("HTTP (80/TCP)", "192.168.1.10", "93.184.216.34", "80", "TCP"),
    ("HTTPS (443/TCP)", "192.168.1.15", "142.250.183.78", "443", "TCP"),
    ("SSH (22/TCP)", "10.0.0.5", "10.0.0.100", "22", "TCP"),
    ("Telnet (23/TCP)", "192.168.1.25", "10.0.0.12", "23", "TCP"),
    ("FTP (21/TCP)", "172.16.0.8", "10.0.0.20", "21", "TCP"),
    ("Unmatched (8080/TCP)", "192.168.1.50", "10.0.0.99", "8080", "TCP"),
]


class TrafficMonitorFrame(ctk.CTkFrame):
    """Interactive packet simulator and rule inspection interface."""

    def __init__(
        self,
        master,
        engine: FirewallEngine,
        on_data_changed: Callable[[], None],
        on_toggle_firewall: Callable[[], None],
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self.engine = engine
        self.on_data_changed = on_data_changed
        self.on_toggle_firewall = on_toggle_firewall
        self._session_history: List[EvaluationResult] = []

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_inactive_banner()
        self._build_main_split()
        self.refresh()

    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 10))
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text="Traffic Monitoring & Packet Inspection",
            font=font(24, "bold"),
            text_color=COLORS["text_primary"],
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            header,
            text="Simulate incoming or outgoing network traffic and inspect firewall rule decisions",
            font=font(12),
            text_color=COLORS["text_secondary"],
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

        self.status_pill = ctk.CTkLabel(
            header,
            text="● FIREWALL ACTIVE",
            font=font(12, "bold"),
            text_color=COLORS["accent_green"],
            fg_color=COLORS["accent_green_bg"],
            corner_radius=16,
            padx=14,
            pady=6,
        )
        self.status_pill.grid(row=0, column=1, rowspan=2, sticky="e")

    def _build_inactive_banner(self) -> None:
        self.inactive_banner = ctk.CTkFrame(
            self,
            fg_color=COLORS["accent_amber_bg"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["accent_amber"],
        )
        self.inactive_banner.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 12))
        self.inactive_banner.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self.inactive_banner,
            text="⚠  FIREWALL IS INACTIVE — Normal rule evaluation is suspended. Click below to re-enable protection.",
            font=font(12, "bold"),
            text_color=COLORS["accent_amber"],
        ).grid(row=0, column=0, sticky="w", padx=16, pady=10)

        ctk.CTkButton(
            self.inactive_banner,
            text="ACTIVATE NOW",
            font=font(11, "bold"),
            height=30,
            corner_radius=6,
            fg_color=COLORS["accent_green"],
            hover_color=COLORS["accent_green_bright"],
            command=self.on_toggle_firewall,
        ).grid(row=0, column=1, padx=14, pady=8)

        # Hide initially if active
        self.inactive_banner.grid_remove()

    def _build_main_split(self) -> None:
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.grid(row=2, column=0, sticky="nsew", padx=24, pady=(4, 20))
        body.grid_columnconfigure(0, weight=5)
        body.grid_columnconfigure(1, weight=6)
        body.grid_rowconfigure(0, weight=1)

        # ---------------- LEFT CARD: Input Form ----------------
        form_card = ctk.CTkFrame(
            body,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        form_card.grid(row=0, column=0, sticky="nsew", padx=(0, 12))

        ctk.CTkLabel(
            form_card,
            text="Simulate Traffic Request",
            font=font(16, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=22, pady=(20, 4))

        ctk.CTkLabel(
            form_card,
            text="Enter packet details below to evaluate against active firewall rules.",
            font=font(11),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=22, pady=(0, 16))

        # Source IP
        self._add_label(form_card, "Source IP Address")
        self.src_ip_entry = ctk.CTkEntry(
            form_card,
            placeholder_text="e.g., 192.168.1.10",
            height=40,
            corner_radius=8,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=font(13, mono=True),
        )
        self.src_ip_entry.pack(fill="x", padx=22, pady=(0, 12))

        # Destination IP
        self._add_label(form_card, "Destination IP Address")
        self.dst_ip_entry = ctk.CTkEntry(
            form_card,
            placeholder_text="e.g., 10.0.0.5",
            height=40,
            corner_radius=8,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=font(13, mono=True),
        )
        self.dst_ip_entry.pack(fill="x", padx=22, pady=(0, 12))

        # Port & Protocol side by side
        row_pp = ctk.CTkFrame(form_card, fg_color="transparent")
        row_pp.pack(fill="x", padx=22, pady=(0, 12))
        row_pp.grid_columnconfigure(0, weight=1)
        row_pp.grid_columnconfigure(1, weight=1)

        port_col = ctk.CTkFrame(row_pp, fg_color="transparent")
        port_col.grid(row=0, column=0, sticky="ew", padx=(0, 8))
        ctk.CTkLabel(
            port_col,
            text="Destination Port (1–65535)",
            font=font(12, "bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(0, 5))
        self.port_entry = ctk.CTkEntry(
            port_col,
            placeholder_text="e.g., 80, 443, 23",
            height=40,
            corner_radius=8,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=font(13, mono=True),
        )
        self.port_entry.pack(fill="x")

        proto_col = ctk.CTkFrame(row_pp, fg_color="transparent")
        proto_col.grid(row=0, column=1, sticky="ew", padx=(8, 0))
        ctk.CTkLabel(
            proto_col,
            text="Protocol",
            font=font(12, "bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(0, 5))
        self.protocol_var = ctk.StringVar(value="TCP")
        self.protocol_seg = ctk.CTkSegmentedButton(
            proto_col,
            values=["TCP", "UDP"],
            variable=self.protocol_var,
            height=40,
            corner_radius=8,
            fg_color=COLORS["bg_input"],
            selected_color=COLORS["accent_blue_dark"],
            selected_hover_color=COLORS["accent_blue"],
            unselected_color=COLORS["bg_card_alt"],
            unselected_hover_color=COLORS["bg_hover"],
            font=font(13, "bold"),
        )
        self.protocol_seg.pack(fill="x")

        # Inline error message label
        self.error_label = ctk.CTkLabel(
            form_card,
            text="",
            font=font(11),
            text_color=COLORS["accent_red"],
            wraplength=390,
            justify="left",
        )
        self.error_label.pack(anchor="w", padx=22, pady=(0, 6))

        # Action Buttons
        btn_row = ctk.CTkFrame(form_card, fg_color="transparent")
        btn_row.pack(fill="x", padx=22, pady=(2, 16))
        btn_row.grid_columnconfigure(0, weight=3)
        btn_row.grid_columnconfigure(1, weight=1)

        self.check_btn = ctk.CTkButton(
            btn_row,
            text="CHECK TRAFFIC",
            font=font(14, "bold"),
            height=44,
            corner_radius=9,
            fg_color=COLORS["accent_blue_dark"],
            hover_color=COLORS["accent_blue"],
            command=self._handle_check_traffic,
        )
        self.check_btn.grid(row=0, column=0, sticky="ew", padx=(0, 8))

        ctk.CTkButton(
            btn_row,
            text="Clear",
            font=font(12, "bold"),
            height=44,
            corner_radius=9,
            fg_color=COLORS["bg_card_alt"],
            hover_color=COLORS["bg_hover"],
            border_width=1,
            border_color=COLORS["border_strong"],
            command=self._clear_form,
        ).grid(row=0, column=1, sticky="ew")

        # Quick Test Presets (useful for live college demonstration)
        ctk.CTkFrame(form_card, height=1, fg_color=COLORS["border"]).pack(fill="x", padx=22, pady=(4, 12))

        ctk.CTkLabel(
            form_card,
            text="Quick Demo Presets",
            font=font(11, "bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=22, pady=(0, 8))

        preset_grid = ctk.CTkFrame(form_card, fg_color="transparent")
        preset_grid.pack(fill="x", padx=22, pady=(0, 18))
        for i in range(3):
            preset_grid.grid_columnconfigure(i, weight=1, uniform="preset")

        for idx, (label, src, dst, port, proto) in enumerate(QUICK_PRESETS):
            r, c = divmod(idx, 3)
            ctk.CTkButton(
                preset_grid,
                text=label,
                font=font(11),
                height=30,
                corner_radius=6,
                fg_color=COLORS["bg_card_alt"],
                hover_color=COLORS["bg_hover"],
                border_width=1,
                border_color=COLORS["border"],
                text_color=COLORS["text_secondary"],
                command=lambda s=src, d=dst, p=port, pr=proto: self._fill_preset(s, d, p, pr),
            ).grid(row=r, column=c, sticky="ew", padx=3, pady=3)

        # Bind Enter key for quick checking
        for entry in (self.src_ip_entry, self.dst_ip_entry, self.port_entry):
            entry.bind("<Return>", lambda _e: self._handle_check_traffic())

        # ---------------- RIGHT CARD: Evaluation Output ----------------
        result_card = ctk.CTkFrame(
            body,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        result_card.grid(row=0, column=1, sticky="nsew")

        ctk.CTkLabel(
            result_card,
            text="Inspection Decision",
            font=font(16, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=22, pady=(20, 12))

        # Dynamic Decision Banner
        self.decision_box = ctk.CTkFrame(
            result_card,
            fg_color=COLORS["bg_card_alt"],
            corner_radius=10,
            border_width=2,
            border_color=COLORS["border_strong"],
        )
        self.decision_box.pack(fill="x", padx=22, pady=(0, 14))

        self.decision_title = ctk.CTkLabel(
            self.decision_box,
            text="AWAITING PACKET",
            font=font(24, "bold"),
            text_color=COLORS["text_secondary"],
        )
        self.decision_title.pack(pady=(16, 4))

        self.decision_subtitle = ctk.CTkLabel(
            self.decision_box,
            text="Submit a traffic request on the left to inspect firewall action.",
            font=font(12),
            text_color=COLORS["text_muted"],
        )
        self.decision_subtitle.pack(pady=(0, 16))

        # Packet Metadata Details
        details_frame = ctk.CTkFrame(
            result_card,
            fg_color=COLORS["bg_card_alt"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        details_frame.pack(fill="x", padx=22, pady=(0, 14))
        details_frame.grid_columnconfigure(1, weight=1)

        self.detail_labels = {}
        fields = [
            ("flow", "Packet Flow"),
            ("port_proto", "Destination Port / Protocol"),
            ("matched_rule", "Matched Rule ID"),
            ("fw_state", "Firewall State"),
        ]
        for row_idx, (key, title) in enumerate(fields):
            ctk.CTkLabel(
                details_frame,
                text=f"{title}:",
                font=font(12, "bold"),
                text_color=COLORS["text_secondary"],
            ).grid(row=row_idx, column=0, sticky="w", padx=14, pady=7)
            val = ctk.CTkLabel(
                details_frame,
                text="—",
                font=font(12, mono=True),
                text_color=COLORS["text_primary"],
            )
            val.grid(row=row_idx, column=1, sticky="e", padx=14, pady=7)
            self.detail_labels[key] = val

        # Detailed Reason Box
        ctk.CTkLabel(
            result_card,
            text="Decision Reason",
            font=font(12, "bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=22, pady=(2, 6))

        self.reason_box = ctk.CTkTextbox(
            result_card,
            height=90,
            corner_radius=8,
            fg_color=COLORS["bg_input"],
            border_width=1,
            border_color=COLORS["border"],
            text_color=COLORS["text_primary"],
            font=font(12),
            wrap="word",
        )
        self.reason_box.pack(fill="x", padx=22, pady=(0, 14))
        self.reason_box.insert("1.0", "No traffic checked yet in this session.")
        self.reason_box.configure(state="disabled")

        # Mini Session History
        ctk.CTkLabel(
            result_card,
            text="Recent Checks (Current Session)",
            font=font(12, "bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=22, pady=(2, 6))

        self.history_box = ctk.CTkScrollableFrame(
            result_card,
            fg_color=COLORS["bg_input"],
            corner_radius=8,
            border_width=1,
            border_color=COLORS["border"],
        )
        self.history_box.pack(fill="both", expand=True, padx=22, pady=(0, 18))
        self._empty_hist_lbl = ctk.CTkLabel(
            self.history_box,
            text="Checks performed here will appear in quick summary below.",
            font=font(11),
            text_color=COLORS["text_muted"],
        )
        self._empty_hist_lbl.pack(pady=14)

    def _add_label(self, parent, text: str) -> None:
        ctk.CTkLabel(
            parent,
            text=text,
            font=font(12, "bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", padx=22, pady=(0, 5))

    # ------------------------------------------------------------------
    # Actions & Handlers
    # ------------------------------------------------------------------
    def _fill_preset(self, src: str, dst: str, port: str, proto: str) -> None:
        self.error_label.configure(text="")
        self.src_ip_entry.delete(0, "end")
        self.src_ip_entry.insert(0, src)
        self.dst_ip_entry.delete(0, "end")
        self.dst_ip_entry.insert(0, dst)
        self.port_entry.delete(0, "end")
        self.port_entry.insert(0, port)
        self.protocol_var.set(proto)

    def _clear_form(self) -> None:
        self.src_ip_entry.delete(0, "end")
        self.dst_ip_entry.delete(0, "end")
        self.port_entry.delete(0, "end")
        self.protocol_var.set("TCP")
        self.error_label.configure(text="")

    def _handle_check_traffic(self) -> None:
        src_ip = self.src_ip_entry.get()
        dst_ip = self.dst_ip_entry.get()
        port = self.port_entry.get()
        protocol = self.protocol_var.get()

        success, result, error_msg = self.engine.evaluate_traffic(
            source_ip=src_ip,
            destination_ip=dst_ip,
            destination_port=port,
            protocol=protocol,
            record_log=True,
        )

        if not success or result is None:
            self.error_label.configure(text=f"⚠ {error_msg}")
            messagebox.showerror("Invalid Input", error_msg)
            return

        self.error_label.configure(text="")
        self._render_result(result)
        self._append_session_history(result)

        # Notify shell so Dashboard and Traffic Logs refresh automatically
        self.on_data_changed()

    def _render_result(self, result: EvaluationResult) -> None:
        if result.decision == "ALLOWED":
            border = COLORS["accent_green"]
            bg = COLORS["accent_green_bg"]
            title_text = "✓  CONNECTION ALLOWED"
            sub_text = "Packet permitted by configured security rule."
        elif result.decision == "INACTIVE":
            border = COLORS["accent_amber"]
            bg = COLORS["accent_amber_bg"]
            title_text = "⚠  FIREWALL INACTIVE"
            sub_text = "Normal rule evaluation was bypassed because the firewall is turned off."
        else:
            border = COLORS["accent_red"]
            bg = COLORS["accent_red_bg"]
            title_text = "✕  CONNECTION BLOCKED"
            sub_text = "Packet denied to protect simulated network resources."

        self.decision_box.configure(fg_color=bg, border_color=border)
        self.decision_title.configure(text=title_text, text_color=border)
        self.decision_subtitle.configure(text=sub_text, text_color=COLORS["text_primary"])

        self.detail_labels["flow"].configure(text=f"{result.source_ip}  →  {result.destination_ip}")
        self.detail_labels["port_proto"].configure(text=f"Port {result.destination_port} / {result.protocol}")
        self.detail_labels["matched_rule"].configure(
            text=f"Rule #{result.matched_rule_id}" if result.matched_rule_id is not None else "None (Default / Inactive)"
        )
        self.detail_labels["fw_state"].configure(
            text="ACTIVE" if result.firewall_active else "INACTIVE",
            text_color=COLORS["accent_green"] if result.firewall_active else COLORS["accent_amber"],
        )

        self.reason_box.configure(state="normal")
        self.reason_box.delete("1.0", "end")
        self.reason_box.insert("1.0", result.reason)
        self.reason_box.configure(state="disabled")

    def _append_session_history(self, result: EvaluationResult) -> None:
        if self._empty_hist_lbl and self._empty_hist_lbl.winfo_exists():
            self._empty_hist_lbl.destroy()
            self._empty_hist_lbl = None

        self._session_history.insert(0, result)

        # Color pill per decision
        if result.decision == "ALLOWED":
            color = COLORS["accent_green"]
            badge_bg = COLORS["accent_green_bg"]
        elif result.decision == "INACTIVE":
            color = COLORS["accent_amber"]
            badge_bg = COLORS["accent_amber_bg"]
        else:
            color = COLORS["accent_red"]
            badge_bg = COLORS["accent_red_bg"]

        row = ctk.CTkFrame(
            self.history_box,
            fg_color=COLORS["bg_card"],
            corner_radius=6,
            border_width=1,
            border_color=COLORS["border"],
        )
        row.pack(fill="x", padx=4, pady=3)
        # Keep newest on top by re-packing? pack(before=...) if possible
        children = self.history_box.winfo_children()
        if len(children) > 1:
            row.pack_configure(before=children[0])

        ctk.CTkLabel(
            row,
            text=f"{result.source_ip} → {result.destination_ip}:{result.destination_port} ({result.protocol})",
            font=font(11, mono=True),
            text_color=COLORS["text_primary"],
        ).pack(side="left", padx=10, pady=6)

        ctk.CTkLabel(
            row,
            text=result.decision,
            font=font(10, "bold"),
            text_color=color,
            fg_color=badge_bg,
            corner_radius=4,
            padx=8,
            pady=2,
        ).pack(side="right", padx=10, pady=5)

    def refresh(self) -> None:
        """Update firewall status indicator and inactive warning banner."""
        if self.engine.is_active:
            self.status_pill.configure(
                text="● FIREWALL ACTIVE",
                text_color=COLORS["accent_green"],
                fg_color=COLORS["accent_green_bg"],
            )
            self.inactive_banner.grid_remove()
        else:
            self.status_pill.configure(
                text="● FIREWALL INACTIVE",
                text_color=COLORS["accent_amber"],
                fg_color=COLORS["accent_amber_bg"],
            )
            self.inactive_banner.grid()
