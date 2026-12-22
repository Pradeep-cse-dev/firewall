"""
modules/traffic_logs.py
-----------------------
Traffic Logs / Audit History page.

Displays all simulated traffic-checking attempts saved in SQLite:
- Date and Time
- Source IP
- Destination IP
- Port
- Protocol
- Firewall Decision
- Reason

Features:
- Real-time keyword search
- Filter by ALL / ALLOWED / BLOCKED / INACTIVE
- Clear Logs button with confirmation dialog
"""

import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable

import customtkinter as ctk

from database import DatabaseManager
from theme import COLORS, apply_row_tags, font


class TrafficLogsFrame(ctk.CTkFrame):
    """Searchable and filterable traffic audit log viewer."""

    def __init__(
        self,
        master,
        db: DatabaseManager,
        on_data_changed: Callable[[], None],
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self.db = db
        self.on_data_changed = on_data_changed

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_toolbar()
        self._build_table_card()
        self.refresh()

    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 12))
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text="Traffic Logs & Audit History",
            font=font(24, "bold"),
            text_color=COLORS["text_primary"],
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            header,
            text="Complete persistent record of every simulated traffic check stored in SQLite",
            font=font(12),
            text_color=COLORS["text_secondary"],
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

        self.count_pill = ctk.CTkLabel(
            header,
            text="0 Entries",
            font=font(12, "bold"),
            text_color=COLORS["accent_blue"],
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            padx=14,
            pady=6,
        )
        self.count_pill.grid(row=0, column=1, rowspan=2, sticky="e")

    def _build_toolbar(self) -> None:
        bar = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        bar.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 14))
        bar.grid_columnconfigure(0, weight=1)

        inner = ctk.CTkFrame(bar, fg_color="transparent")
        inner.pack(fill="x", padx=16, pady=12)
        inner.grid_columnconfigure(0, weight=1)

        # Search Entry
        self.search_entry = ctk.CTkEntry(
            inner,
            placeholder_text="Search by IP address, port, protocol, decision, reason, or date...",
            height=38,
            corner_radius=8,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            text_color=COLORS["text_primary"],
            font=font(12),
        )
        self.search_entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.search_entry.bind("<KeyRelease>", lambda _e: self.refresh())

        # Decision Filter Segmented Button
        self.filter_var = ctk.StringVar(value="ALL")
        self.filter_seg = ctk.CTkSegmentedButton(
            inner,
            values=["ALL", "ALLOWED", "BLOCKED", "INACTIVE"],
            variable=self.filter_var,
            height=38,
            corner_radius=8,
            fg_color=COLORS["bg_input"],
            selected_color=COLORS["accent_blue_dark"],
            selected_hover_color=COLORS["accent_blue"],
            unselected_color=COLORS["bg_card_alt"],
            unselected_hover_color=COLORS["bg_hover"],
            font=font(11, "bold"),
            command=lambda _v: self.refresh(),
        )
        self.filter_seg.grid(row=0, column=1, padx=(0, 10))

        # Reset Filters
        ctk.CTkButton(
            inner,
            text="Reset",
            font=font(12, "bold"),
            height=38,
            width=76,
            corner_radius=8,
            fg_color=COLORS["bg_card_alt"],
            hover_color=COLORS["bg_hover"],
            border_width=1,
            border_color=COLORS["border_strong"],
            command=self._reset_filters,
        ).grid(row=0, column=2, padx=(0, 10))

        # Clear Logs
        ctk.CTkButton(
            inner,
            text="CLEAR LOGS",
            font=font(12, "bold"),
            height=38,
            width=120,
            corner_radius=8,
            fg_color=COLORS["accent_red_dark"],
            hover_color=COLORS["accent_red"],
            command=self._handle_clear_logs,
        ).grid(row=0, column=3)

    def _build_table_card(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        card.grid(row=2, column=0, sticky="nsew", padx=24, pady=(0, 20))

        tree_frame = tk.Frame(card, bg=COLORS["bg_card"])
        tree_frame.pack(fill="both", expand=True, padx=14, pady=(14, 8))

        columns = ("timestamp", "source_ip", "destination_ip", "port", "protocol", "decision", "reason")
        self.logs_tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            style="Cyber.Treeview",
            selectmode="browse",
        )

        headings = {
            "timestamp": ("Date and Time", 148, "center"),
            "source_ip": ("Source IP", 125, "center"),
            "destination_ip": ("Destination IP", 125, "center"),
            "port": ("Port", 68, "center"),
            "protocol": ("Protocol", 78, "center"),
            "decision": ("Firewall Decision", 120, "center"),
            "reason": ("Reason", 360, "w"),
        }
        for col, (text, width, anchor) in headings.items():
            self.logs_tree.heading(col, text=text, anchor=anchor)
            self.logs_tree.column(col, width=width, minwidth=60, anchor=anchor, stretch=(col == "reason"))

        v_scroll = ttk.Scrollbar(
            tree_frame,
            orient="vertical",
            command=self.logs_tree.yview,
            style="Cyber.Vertical.TScrollbar",
        )
        h_scroll = ttk.Scrollbar(
            tree_frame,
            orient="horizontal",
            command=self.logs_tree.xview,
            style="Cyber.Horizontal.TScrollbar",
        )
        self.logs_tree.configure(yscrollcommand=v_scroll.set, xscrollcommand=h_scroll.set)

        self.logs_tree.grid(row=0, column=0, sticky="nsew")
        v_scroll.grid(row=0, column=1, sticky="ns")
        h_scroll.grid(row=1, column=0, sticky="ew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        apply_row_tags(self.logs_tree)

        # Footer summary bar
        footer = ctk.CTkFrame(card, fg_color="transparent")
        footer.pack(fill="x", padx=18, pady=(0, 12))

        self.footer_status_lbl = ctk.CTkLabel(
            footer,
            text="Showing 0 log entries",
            font=font(11),
            text_color=COLORS["text_muted"],
        )
        self.footer_status_lbl.pack(side="left")

        ctk.CTkLabel(
            footer,
            text="Color Legend:   ■ Green = ALLOWED     ■ Red = BLOCKED     ■ Amber = INACTIVE",
            font=font(11),
            text_color=COLORS["text_secondary"],
        ).pack(side="right")

    # ------------------------------------------------------------------
    # Handlers
    # ------------------------------------------------------------------
    def _reset_filters(self) -> None:
        self.search_entry.delete(0, "end")
        self.filter_var.set("ALL")
        self.refresh()

    def _handle_clear_logs(self) -> None:
        stats = self.db.get_statistics()
        if stats["total"] == 0:
            messagebox.showinfo("Logs Empty", "There are no traffic logs to clear.")
            return

        confirm = messagebox.askyesno(
            "Confirm Clear Logs",
            f"Are you sure you want to permanently delete all {stats['total']} traffic log entries?\n\n"
            "This action cannot be undone.",
        )
        if not confirm:
            return

        deleted = self.db.clear_traffic_logs()
        messagebox.showinfo("Logs Cleared", f"Deleted {deleted} traffic log entries from the database.")
        self.refresh()
        self.on_data_changed()

    def refresh(self) -> None:
        """Query SQLite with current search & filter values and populate table."""
        for item in self.logs_tree.get_children():
            self.logs_tree.delete(item)

        search_q = self.search_entry.get().strip()
        decision_filter = self.filter_var.get()

        rows = self.db.get_traffic_logs(search_query=search_q, decision_filter=decision_filter)
        for row in rows:
            decision = row["decision"].upper()
            if decision == "ALLOWED":
                tag = "allowed"
            elif decision == "INACTIVE":
                tag = "inactive"
            else:
                tag = "blocked"

            self.logs_tree.insert(
                "",
                "end",
                values=(
                    row["timestamp"],
                    row["source_ip"],
                    row["destination_ip"],
                    row["destination_port"],
                    row["protocol"],
                    decision,
                    row["reason"],
                ),
                tags=(tag,),
            )

        total_all = self.db.get_statistics()["total"]
        self.count_pill.configure(text=f"{len(rows)} / {total_all} Entries")
        filter_note = f" (filtered by {decision_filter})" if decision_filter != "ALL" else ""
        search_note = f" matching '{search_q}'" if search_q else ""
        self.footer_status_lbl.configure(
            text=f"Showing {len(rows)} of {total_all} log entries{filter_note}{search_note}."
        )
