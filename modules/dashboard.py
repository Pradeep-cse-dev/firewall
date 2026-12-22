"""
modules/dashboard.py
--------------------
Main SOC Dashboard view displaying:
- 4 KPI Cards (Total Requests, Allowed, Blocked, Firewall Status)
- Matplotlib Pie/Donut Chart (Allowed vs Blocked traffic)
- Active Security Rules & Policy Summary card
- Recent Traffic Activity table (live SQLite data)
"""

import tkinter as tk
from tkinter import ttk
from typing import Callable

import customtkinter as ctk
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure

from database import DatabaseManager
from firewall_engine import FirewallEngine
from theme import COLORS, apply_row_tags, font


class DashboardFrame(ctk.CTkFrame):
    """Overview dashboard displaying live firewall metrics and charts."""

    def __init__(
        self,
        master,
        db: DatabaseManager,
        engine: FirewallEngine,
        on_toggle_firewall: Callable[[], None],
        on_navigate: Callable[[str], None],
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self.db = db
        self.engine = engine
        self.on_toggle_firewall = on_toggle_firewall
        self.on_navigate = on_navigate

        self._chart_figure: Figure | None = None
        self._chart_canvas: FigureCanvasTkAgg | None = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_kpi_cards()
        self._build_content_area()
        self.refresh()

    # ------------------------------------------------------------------
    # UI Construction
    # ------------------------------------------------------------------
    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 14))
        header.grid_columnconfigure(0, weight=1)

        title_col = ctk.CTkFrame(header, fg_color="transparent")
        title_col.grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            title_col,
            text="Security Operations Dashboard",
            font=font(24, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")

        ctk.CTkLabel(
            title_col,
            text="Real-time overview of simulated network traffic filtering and rule enforcement",
            font=font(12),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 0))

        # Quick actions on header right
        actions = ctk.CTkFrame(header, fg_color="transparent")
        actions.grid(row=0, column=1, sticky="e")

        self.toggle_btn = ctk.CTkButton(
            actions,
            text="DEACTIVATE FIREWALL",
            font=font(12, "bold"),
            height=38,
            corner_radius=8,
            fg_color=COLORS["accent_red_dark"],
            hover_color=COLORS["accent_red"],
            command=self.on_toggle_firewall,
        )
        self.toggle_btn.pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            actions,
            text="Inspect Traffic",
            font=font(12, "bold"),
            height=38,
            corner_radius=8,
            fg_color=COLORS["accent_blue_dark"],
            hover_color=COLORS["accent_blue"],
            command=lambda: self.on_navigate("monitor"),
        ).pack(side="left")

    def _build_kpi_cards(self) -> None:
        cards_row = ctk.CTkFrame(self, fg_color="transparent")
        cards_row.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 16))
        for col in range(4):
            cards_row.grid_columnconfigure(col, weight=1, uniform="kpi")

        self.card_total_val, self.card_total_sub = self._create_kpi_card(
            cards_row, 0, "TOTAL TRAFFIC REQUESTS", "0", "All inspected packets", COLORS["accent_blue"]
        )
        self.card_allowed_val, self.card_allowed_sub = self._create_kpi_card(
            cards_row, 1, "ALLOWED CONNECTIONS", "0", "0.0% of total", COLORS["accent_green"]
        )
        self.card_blocked_val, self.card_blocked_sub = self._create_kpi_card(
            cards_row, 2, "BLOCKED CONNECTIONS", "0", "0.0% of total", COLORS["accent_red"]
        )
        self.card_status_val, self.card_status_sub = self._create_kpi_card(
            cards_row, 3, "FIREWALL STATUS", "ACTIVE", "Rule enforcement ON", COLORS["accent_green"]
        )
        # Keep reference to status card widgets so colors update dynamically
        self._status_bar = self.card_status_val.master.master.winfo_children()[0]

    def _create_kpi_card(
        self,
        parent,
        column: int,
        title: str,
        value: str,
        subtitle: str,
        accent_color: str,
    ):
        outer = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        pad_right = 0 if column == 3 else 12
        outer.grid(row=0, column=column, sticky="nsew", padx=(0, pad_right))

        # Colored top accent strip
        bar = ctk.CTkFrame(outer, height=4, corner_radius=2, fg_color=accent_color)
        bar.pack(fill="x", padx=14, pady=(12, 0))

        body = ctk.CTkFrame(outer, fg_color="transparent")
        body.pack(fill="both", expand=True, padx=16, pady=(12, 16))

        ctk.CTkLabel(
            body,
            text=title,
            font=font(11, "bold"),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w")

        val_label = ctk.CTkLabel(
            body,
            text=value,
            font=font(28, "bold"),
            text_color=COLORS["text_primary"] if title != "FIREWALL STATUS" else accent_color,
        )
        val_label.pack(anchor="w", pady=(6, 2))

        sub_label = ctk.CTkLabel(
            body,
            text=subtitle,
            font=font(11),
            text_color=COLORS["text_muted"],
        )
        sub_label.pack(anchor="w")

        return val_label, sub_label

    def _build_content_area(self) -> None:
        content = ctk.CTkFrame(self, fg_color="transparent")
        content.grid(row=2, column=0, sticky="nsew", padx=24, pady=(0, 20))
        content.grid_columnconfigure(0, weight=5)
        content.grid_columnconfigure(1, weight=7)
        content.grid_rowconfigure(0, weight=3)
        content.grid_rowconfigure(1, weight=4)

        # ---- Top-Left: Pie Chart Card ----
        chart_card = ctk.CTkFrame(
            content,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        chart_card.grid(row=0, column=0, sticky="nsew", padx=(0, 12), pady=(0, 14))

        chart_header = ctk.CTkFrame(chart_card, fg_color="transparent")
        chart_header.pack(fill="x", padx=18, pady=(14, 0))
        ctk.CTkLabel(
            chart_header,
            text="Traffic Distribution",
            font=font(15, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(side="left")
        ctk.CTkLabel(
            chart_header,
            text="Allowed vs Blocked",
            font=font(11),
            text_color=COLORS["text_muted"],
        ).pack(side="right")

        self.chart_container = ctk.CTkFrame(chart_card, fg_color="transparent")
        self.chart_container.pack(fill="both", expand=True, padx=10, pady=(4, 10))

        self._chart_figure = Figure(figsize=(4.4, 2.7), dpi=100, facecolor=COLORS["bg_card"])
        self._chart_canvas = FigureCanvasTkAgg(self._chart_figure, master=self.chart_container)
        self._chart_canvas.get_tk_widget().configure(bg=COLORS["bg_card"], highlightthickness=0)
        self._chart_canvas.get_tk_widget().pack(fill="both", expand=True)

        # ---- Top-Right: Policy & Rules Summary Card ----
        summary_card = ctk.CTkFrame(
            content,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        summary_card.grid(row=0, column=1, sticky="nsew", pady=(0, 14))

        sum_header = ctk.CTkFrame(summary_card, fg_color="transparent")
        sum_header.pack(fill="x", padx=18, pady=(14, 8))
        ctk.CTkLabel(
            sum_header,
            text="Firewall Policy Summary",
            font=font(15, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        ctk.CTkButton(
            sum_header,
            text="Manage Rules →",
            font=font(11, "bold"),
            height=28,
            corner_radius=6,
            fg_color=COLORS["bg_hover"],
            hover_color=COLORS["accent_blue_dark"],
            command=lambda: self.on_navigate("rules"),
        ).pack(side="right")

        metrics_grid = ctk.CTkFrame(summary_card, fg_color="transparent")
        metrics_grid.pack(fill="x", padx=18, pady=(2, 10))
        for c in range(3):
            metrics_grid.grid_columnconfigure(c, weight=1, uniform="m")

        self.rule_total_lbl = self._create_mini_stat(metrics_grid, 0, "Total Rules", "0", COLORS["accent_blue"])
        self.rule_allow_lbl = self._create_mini_stat(metrics_grid, 1, "ALLOW Rules", "0", COLORS["accent_green"])
        self.rule_block_lbl = self._create_mini_stat(metrics_grid, 2, "BLOCK Rules", "0", COLORS["accent_red"])

        # Priority explainer strip
        policy_box = ctk.CTkFrame(
            summary_card,
            fg_color=COLORS["bg_card_alt"],
            corner_radius=8,
            border_width=1,
            border_color=COLORS["border"],
        )
        policy_box.pack(fill="both", expand=True, padx=18, pady=(4, 16))

        ctk.CTkLabel(
            policy_box,
            text="Evaluation Priority Order",
            font=font(12, "bold"),
            text_color=COLORS["accent_blue"],
        ).pack(anchor="w", padx=14, pady=(10, 4))

        for line in (
            "1. Explicit BLOCK rules take highest precedence over ALLOW rules.",
            "2. Explicit ALLOW rules permit matching authorized connections.",
            "3. Unmatched packets are BLOCKED by default (Default-Deny).",
            "4. Safe Simulation: Never modifies Windows Firewall or live network.",
        ):
            ctk.CTkLabel(
                policy_box,
                text=line,
                font=font(11),
                text_color=COLORS["text_secondary"],
                anchor="w",
            ).pack(fill="x", padx=14, pady=1)

        # ---- Bottom Span: Recent Traffic Activity Table ----
        table_card = ctk.CTkFrame(
            content,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        table_card.grid(row=1, column=0, columnspan=2, sticky="nsew")

        tbl_header = ctk.CTkFrame(table_card, fg_color="transparent")
        tbl_header.pack(fill="x", padx=18, pady=(14, 8))

        ctk.CTkLabel(
            tbl_header,
            text="Recent Traffic Activity",
            font=font(15, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        ctk.CTkLabel(
            tbl_header,
            text="(Latest 10 requests)",
            font=font(11),
            text_color=COLORS["text_muted"],
        ).pack(side="left", padx=(8, 0))

        ctk.CTkButton(
            tbl_header,
            text="View Full Logs →",
            font=font(11, "bold"),
            height=28,
            corner_radius=6,
            fg_color=COLORS["bg_hover"],
            hover_color=COLORS["accent_blue_dark"],
            command=lambda: self.on_navigate("logs"),
        ).pack(side="right")

        tree_frame = tk.Frame(table_card, bg=COLORS["bg_card"])
        tree_frame.pack(fill="both", expand=True, padx=14, pady=(0, 14))

        columns = ("timestamp", "source_ip", "destination_ip", "port", "protocol", "decision", "reason")
        self.recent_tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            style="Cyber.Treeview",
            selectmode="browse",
        )

        headings = {
            "timestamp": ("Date & Time", 145, "center"),
            "source_ip": ("Source IP", 120, "center"),
            "destination_ip": ("Destination IP", 120, "center"),
            "port": ("Port", 65, "center"),
            "protocol": ("Protocol", 75, "center"),
            "decision": ("Decision", 95, "center"),
            "reason": ("Reason", 320, "w"),
        }
        for col, (text, width, anchor) in headings.items():
            self.recent_tree.heading(col, text=text, anchor=anchor)
            self.recent_tree.column(col, width=width, minwidth=55, anchor=anchor, stretch=(col == "reason"))

        v_scroll = ttk.Scrollbar(
            tree_frame,
            orient="vertical",
            command=self.recent_tree.yview,
            style="Cyber.Vertical.TScrollbar",
        )
        self.recent_tree.configure(yscrollcommand=v_scroll.set)
        self.recent_tree.pack(side="left", fill="both", expand=True)
        v_scroll.pack(side="right", fill="y")

        apply_row_tags(self.recent_tree)

    def _create_mini_stat(self, parent, col: int, label: str, value: str, color: str):
        box = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_card_alt"],
            corner_radius=8,
            border_width=1,
            border_color=COLORS["border"],
        )
        box.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 6, 0))

        ctk.CTkLabel(box, text=label, font=font(11), text_color=COLORS["text_muted"]).pack(pady=(8, 0))
        val_lbl = ctk.CTkLabel(box, text=value, font=font(20, "bold"), text_color=color)
        val_lbl.pack(pady=(0, 8))
        return val_lbl

    # ------------------------------------------------------------------
    # Data Refresh
    # ------------------------------------------------------------------
    def refresh(self) -> None:
        """Reload KPI cards, pie chart, rule summary, and recent activity table."""
        stats = self.db.get_statistics()
        rules = self.db.get_all_rules()

        total = stats["total"]
        allowed = stats["allowed"]
        blocked = stats["blocked"]
        inactive = stats["inactive"]

        allow_pct = (allowed / total * 100.0) if total else 0.0
        block_pct = (blocked / total * 100.0) if total else 0.0

        self.card_total_val.configure(text=str(total))
        self.card_total_sub.configure(
            text=f"{inactive} checked while inactive" if inactive else "All inspected packets"
        )
        self.card_allowed_val.configure(text=str(allowed))
        self.card_allowed_sub.configure(text=f"{allow_pct:.1f}% of total requests")
        self.card_blocked_val.configure(text=str(blocked))
        self.card_blocked_sub.configure(text=f"{block_pct:.1f}% of total requests")

        # Update Firewall Status Card & Toggle Button
        if self.engine.is_active:
            self.card_status_val.configure(text="ACTIVE", text_color=COLORS["accent_green"])
            self.card_status_sub.configure(text="Packet filtering enabled")
            self._status_bar.configure(fg_color=COLORS["accent_green"])
            self.toggle_btn.configure(
                text="DEACTIVATE FIREWALL",
                fg_color=COLORS["accent_red_dark"],
                hover_color=COLORS["accent_red"],
            )
        else:
            self.card_status_val.configure(text="INACTIVE", text_color=COLORS["accent_amber"])
            self.card_status_sub.configure(text="Rule evaluation paused")
            self._status_bar.configure(fg_color=COLORS["accent_amber"])
            self.toggle_btn.configure(
                text="ACTIVATE FIREWALL",
                fg_color=COLORS["accent_green"],
                hover_color=COLORS["accent_green_bright"],
            )

        # Rule counts
        allow_rules = sum(1 for r in rules if r["action"].upper() == "ALLOW")
        block_rules = sum(1 for r in rules if r["action"].upper() == "BLOCK")
        self.rule_total_lbl.configure(text=str(len(rules)))
        self.rule_allow_lbl.configure(text=str(allow_rules))
        self.rule_block_lbl.configure(text=str(block_rules))

        # Redraw Pie Chart
        self._update_pie_chart(allowed, blocked, inactive)

        # Populate Recent Traffic Table
        for item in self.recent_tree.get_children():
            self.recent_tree.delete(item)

        recent_logs = self.db.get_traffic_logs(limit=10)
        for row in recent_logs:
            decision = row["decision"].upper()
            if decision == "ALLOWED":
                tag = "allowed"
            elif decision == "INACTIVE":
                tag = "inactive"
            else:
                tag = "blocked"

            self.recent_tree.insert(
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

    def _update_pie_chart(self, allowed: int, blocked: int, inactive: int) -> None:
        """Render an embedded Matplotlib donut chart matching the dark theme."""
        if self._chart_figure is None or self._chart_canvas is None:
            return

        self._chart_figure.clear()
        ax = self._chart_figure.add_subplot(111)
        ax.set_facecolor(COLORS["bg_card"])

        total = allowed + blocked + inactive
        if total == 0:
            # Clean empty-state ring
            ax.pie(
                [1],
                colors=[COLORS["border_strong"]],
                startangle=90,
                wedgeprops=dict(width=0.38, edgecolor=COLORS["bg_card"], linewidth=2),
            )
            ax.text(
                0,
                0,
                "No Traffic\nYet",
                ha="center",
                va="center",
                color=COLORS["text_secondary"],
                fontsize=11,
                fontweight="bold",
            )
        else:
            sizes = []
            labels = []
            colors = []
            if allowed > 0:
                sizes.append(allowed)
                labels.append(f"Allowed ({allowed})")
                colors.append(COLORS["accent_green"])
            if blocked > 0:
                sizes.append(blocked)
                labels.append(f"Blocked ({blocked})")
                colors.append(COLORS["accent_red"])
            if inactive > 0:
                sizes.append(inactive)
                labels.append(f"Inactive ({inactive})")
                colors.append(COLORS["accent_amber"])

            wedges, _, autotexts = ax.pie(
                sizes,
                colors=colors,
                autopct="%1.1f%%",
                pctdistance=0.79,
                startangle=140,
                wedgeprops=dict(width=0.40, edgecolor=COLORS["bg_card"], linewidth=2),
                textprops=dict(color="#FFFFFF", fontsize=9, fontweight="bold"),
            )
            for t in autotexts:
                t.set_color("#FFFFFF")

            ax.text(
                0,
                0,
                f"{total}\nTotal",
                ha="center",
                va="center",
                color=COLORS["text_primary"],
                fontsize=12,
                fontweight="bold",
            )

            ax.legend(
                wedges,
                labels,
                loc="center left",
                bbox_to_anchor=(0.95, 0.5),
                frameon=False,
                labelcolor=COLORS["text_primary"],
                fontsize=9,
            )

        self._chart_figure.subplots_adjust(left=0.02, right=0.68 if total > 0 else 0.98, top=0.95, bottom=0.05)
        self._chart_canvas.draw_idle()
