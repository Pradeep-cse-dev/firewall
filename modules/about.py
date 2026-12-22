"""
modules/about.py
----------------
About Project documentation page suitable for a college-level
Cryptography and Network Security ABA demonstration.
"""

import customtkinter as ctk

from theme import COLORS, font


class AboutFrame(ctk.CTkFrame):
    """Scrollable project overview, architecture notes, and disclaimers."""

    def __init__(self, master) -> None:
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        # Header
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 10))
        ctk.CTkLabel(
            header,
            text="About Project",
            font=font(24, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            header,
            text="Cryptography and Network Security — College ABA Project Documentation",
            font=font(12),
            text_color=COLORS["text_secondary"],
        ).pack(anchor="w", pady=(2, 0))

        # Scrollable content area
        scroll = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll.grid(row=1, column=0, sticky="nsew", padx=20, pady=(0, 16))
        scroll.grid_columnconfigure(0, weight=1)
        scroll.grid_columnconfigure(1, weight=1)

        # Hero Card
        hero = ctk.CTkFrame(
            scroll,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["accent_blue_dark"],
        )
        hero.grid(row=0, column=0, columnspan=2, sticky="ew", padx=6, pady=(4, 14))

        ctk.CTkLabel(
            hero,
            text="FIREWALL SIMULATION AND NETWORK TRAFFIC FILTERING SYSTEM",
            font=font(19, "bold"),
            text_color=COLORS["accent_blue"],
            wraplength=860,
            justify="left",
        ).pack(anchor="w", padx=22, pady=(20, 8))

        ctk.CTkLabel(
            hero,
            text=(
                "This project demonstrates the working of a firewall by monitoring simulated "
                "network traffic and filtering incoming and outgoing connection requests based "
                "on predefined security rules. It identifies permitted and unauthorized traffic "
                "and maintains logs of network activity."
            ),
            font=font(13),
            text_color=COLORS["text_primary"],
            wraplength=860,
            justify="left",
        ).pack(anchor="w", padx=22, pady=(0, 18))

        # Row 1: Objective & Technologies Used
        self._info_card(
            scroll,
            row=1,
            col=0,
            title="Project Objective",
            accent=COLORS["accent_green"],
            items=[
                "• Simulate how packet-filtering firewalls inspect source IP, destination IP, port, and protocol.",
                "• Enforce a clear rule-priority model where explicit BLOCK rules override ALLOW rules.",
                "• Implement a secure Default-Deny policy for all unmatched connection attempts.",
                "• Provide real-time visualization of allowed versus blocked traffic statistics.",
                "• Maintain a searchable, persistent SQLite audit trail for forensic review.",
                "• Demonstrate firewall activation and deactivation safely without altering OS settings.",
            ],
        )

        self._info_card(
            scroll,
            row=1,
            col=1,
            title="Technologies Used",
            accent=COLORS["accent_blue"],
            items=[
                "• Python 3 — Core application logic, packet validation, and rule engine.",
                "• CustomTkinter & Tkinter — Modern dark cybersecurity desktop GUI.",
                "• SQLite 3 — Embedded persistent database for firewall rules and traffic logs.",
                "• Matplotlib — Interactive donut/pie chart visualization on the dashboard.",
                "• Python `ipaddress` module — Strict IPv4, IPv6, and CIDR subnet validation.",
                "• Modular Architecture — Clean separation between UI, engine, and database layers.",
            ],
        )

        # Row 2: Working Principle (full width)
        self._info_card(
            scroll,
            row=2,
            col=0,
            colspan=2,
            title="Working Principle & Rule Evaluation Flow",
            accent=COLORS["accent_purple"],
            items=[
                "Step 1 — Input & Validation: The user submits Source IP, Destination IP, Destination Port (1–65535), and Protocol (TCP/UDP). All fields are strictly validated before evaluation.",
                "Step 2 — Firewall State Check: If the simulated firewall is INACTIVE, rule evaluation is bypassed and the attempt is clearly marked and logged as INACTIVE.",
                "Step 3 — Rule Matching (Priority 1 — Explicit BLOCK): All rules stored in SQLite are checked. If any BLOCK rule matches (exact IP, CIDR subnet, or ANY), the packet is immediately BLOCKED.",
                "Step 4 — Rule Matching (Priority 2 — Explicit ALLOW): If no BLOCK rule matches, the engine checks for matching ALLOW rules. If found, the connection is ALLOWED.",
                "Step 5 — Default-Deny Policy (Priority 3 — Implicit BLOCK): If no rule matches the request, the traffic is BLOCKED by default to minimize attack surface.",
                "Step 6 — Logging & Live Update: Every check is saved to the `traffic_logs` SQLite table. Dashboard cards, pie chart, and audit logs refresh automatically.",
            ],
        )

        # Row 3: Applications & Safe Simulation Notice
        self._info_card(
            scroll,
            row=3,
            col=0,
            title="Applications of Firewalls",
            accent=COLORS["accent_blue"],
            items=[
                "• Enterprise Perimeter Security — Protecting internal corporate LANs from external threats.",
                "• Cloud & Data Center Segmentation — Isolating application tiers and sensitive databases.",
                "• Banking & E-Commerce — Blocking unauthorized ports (e.g., Telnet/FTP) while permitting HTTPS.",
                "• Academic & Research Labs — Safe testing and teaching of ACLs and Zero-Trust filtering.",
                "• Home & Endpoint Protection — Preventing malware command-and-control connections.",
            ],
        )

        self._info_card(
            scroll,
            row=3,
            col=1,
            title="Safe Simulation Disclaimer",
            accent=COLORS["accent_amber"],
            items=[
                "• This application is strictly an educational desktop simulation.",
                "• It does NOT modify Windows Firewall rules or OS networking settings.",
                "• It does NOT capture, intercept, block, or transmit real network packets.",
                "• Default rules illustrate common security policies (allowing HTTP 80, HTTPS 443, SSH 22; blocking Telnet 23 and FTP 21).",
                "• All rules and logs are stored locally inside `database/firewall.db`.",
            ],
        )

    def _info_card(
        self,
        parent,
        row: int,
        col: int,
        title: str,
        accent: str,
        items: list[str],
        colspan: int = 1,
    ) -> None:
        card = ctk.CTkFrame(
            parent,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        card.grid(
            row=row,
            column=col,
            columnspan=colspan,
            sticky="nsew",
            padx=6,
            pady=(0, 14),
        )

        # Accent header bar
        bar = ctk.CTkFrame(card, height=3, fg_color=accent, corner_radius=2)
        bar.pack(fill="x", padx=16, pady=(12, 0))

        ctk.CTkLabel(
            card,
            text=title,
            font=font(15, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w", padx=18, pady=(10, 8))

        for item in items:
            ctk.CTkLabel(
                card,
                text=item,
                font=font(12),
                text_color=COLORS["text_secondary"],
                wraplength=820 if colspan == 2 else 400,
                justify="left",
                anchor="w",
            ).pack(fill="x", padx=18, pady=3)

        ctk.CTkFrame(card, height=12, fg_color="transparent").pack()
