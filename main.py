"""
main.py
-------
Entry point for the Firewall Simulation and Network Traffic Filtering System.

Sets up the CustomTkinter dark cybersecurity window, initializes SQLite and
the firewall simulation engine, builds the left navigation sidebar, and
manages switching between all five functional modules:
1. Dashboard
2. Traffic Monitoring
3. Firewall Rules
4. Traffic Logs
5. About Project
6. Exit
"""

import os
import tkinter as tk
from tkinter import messagebox

import customtkinter as ctk

from database import DatabaseManager
from firewall_engine import FirewallEngine
from modules.about import AboutFrame
from modules.dashboard import DashboardFrame
from modules.firewall_rules import FirewallRulesFrame
from modules.traffic_logs import TrafficLogsFrame
from modules.traffic_monitor import TrafficMonitorFrame
from theme import COLORS, configure_treeview_style, font


# Configure global CustomTkinter theme before creating windows
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue")


class FirewallApp(ctk.CTk):
    """Main desktop application shell with sidebar navigation."""

    APP_TITLE = "FIREWALL SIMULATION AND NETWORK TRAFFIC FILTERING SYSTEM"

    def __init__(self) -> None:
        super().__init__()

        self.title(self.APP_TITLE)
        self.geometry("1320x820")
        self.minsize(1100, 700)
        self.configure(fg_color=COLORS["bg_root"])

        # Center window slightly nicely on launch
        self._set_window_icon()

        # Configure dark styling for all ttk.Treeview tables
        configure_treeview_style("Cyber.Treeview")

        # Initialize core backend services
        self.db = DatabaseManager()
        self.engine = FirewallEngine(self.db)

        # Layout: Fixed left sidebar + expandable main content area
        self.grid_columnconfigure(0, weight=0, minsize=250)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.nav_buttons: dict[str, ctk.CTkButton] = {}
        self.pages: dict[str, ctk.CTkFrame] = {}
        self.current_page_key: str = ""

        self._build_sidebar()
        self._build_pages()

        # Handle window close button cleanly
        self.protocol("WM_DELETE_WINDOW", self._handle_exit)

        # Show Dashboard by default
        self.navigate_to("dashboard")

    # ------------------------------------------------------------------
    # Window Icon (optional PNG in assets/)
    # ------------------------------------------------------------------
    def _set_window_icon(self) -> None:
        icon_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets", "shield_icon.png")
        if os.path.exists(icon_path):
            try:
                self._icon_image = tk.PhotoImage(file=icon_path)
                self.iconphoto(True, self._icon_image)
            except tk.TclError:
                pass

    # ------------------------------------------------------------------
    # Sidebar Navigation
    # ------------------------------------------------------------------
    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(
            self,
            width=250,
            corner_radius=0,
            fg_color=COLORS["bg_sidebar"],
            border_width=1,
            border_color=COLORS["border"],
        )
        sidebar.grid(row=0, column=0, sticky="nsew")
        sidebar.grid_propagate(False)

        # Brand Logo Block
        brand_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        brand_frame.pack(fill="x", padx=18, pady=(22, 16))

        logo_row = ctk.CTkFrame(brand_frame, fg_color="transparent")
        logo_row.pack(fill="x")

        # Draw crisp vector shield emblem on a small Canvas
        emblem = tk.Canvas(
            logo_row,
            width=36,
            height=40,
            bg=COLORS["bg_sidebar"],
            highlightthickness=0,
        )
        emblem.pack(side="left", padx=(0, 10))
        emblem.create_polygon(
            18, 2, 33, 8, 31, 24, 18, 37, 5, 24, 3, 8,
            fill=COLORS["bg_active_nav"],
            outline=COLORS["accent_blue"],
            width=2,
        )
        emblem.create_polygon(
            18, 9, 27, 13, 25, 23, 18, 30, 11, 23, 9, 13,
            fill=COLORS["accent_green"],
            outline="",
        )

        text_col = ctk.CTkFrame(logo_row, fg_color="transparent")
        text_col.pack(side="left", fill="x")
        ctk.CTkLabel(
            text_col,
            text="CYBERSHIELD",
            font=font(16, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(anchor="w")
        ctk.CTkLabel(
            text_col,
            text="Firewall Simulator",
            font=font(11),
            text_color=COLORS["accent_blue"],
        ).pack(anchor="w")

        ctk.CTkFrame(sidebar, height=1, fg_color=COLORS["border"]).pack(fill="x", padx=16, pady=(4, 16))

        # Section Label
        ctk.CTkLabel(
            sidebar,
            text="NAVIGATION",
            font=font(10, "bold"),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=22, pady=(0, 8))

        # Navigation Buttons
        nav_items = [
            ("dashboard", "  Dashboard"),
            ("monitor", "  Traffic Monitoring"),
            ("rules", "  Firewall Rules"),
            ("logs", "  Traffic Logs"),
            ("about", "  About Project"),
        ]

        for key, label in nav_items:
            btn = ctk.CTkButton(
                sidebar,
                text=label,
                font=font(13, "bold"),
                height=42,
                corner_radius=8,
                anchor="w",
                fg_color="transparent",
                hover_color=COLORS["bg_hover"],
                text_color=COLORS["text_secondary"],
                command=lambda k=key: self.navigate_to(k),
            )
            btn.pack(fill="x", padx=14, pady=3)
            self.nav_buttons[key] = btn

        # Spacer to push status panel & exit to the bottom
        spacer = ctk.CTkFrame(sidebar, fg_color="transparent")
        spacer.pack(fill="both", expand=True)

        # Compact Firewall Control Card inside Sidebar
        status_card = ctk.CTkFrame(
            sidebar,
            fg_color=COLORS["bg_card"],
            corner_radius=10,
            border_width=1,
            border_color=COLORS["border"],
        )
        status_card.pack(fill="x", padx=14, pady=(0, 12))

        ctk.CTkLabel(
            status_card,
            text="FIREWALL ENGINE",
            font=font(10, "bold"),
            text_color=COLORS["text_muted"],
        ).pack(anchor="w", padx=14, pady=(10, 2))

        self.sidebar_status_lbl = ctk.CTkLabel(
            status_card,
            text="● ACTIVE",
            font=font(13, "bold"),
            text_color=COLORS["accent_green"],
        )
        self.sidebar_status_lbl.pack(anchor="w", padx=14, pady=(0, 8))

        self.sidebar_toggle_btn = ctk.CTkButton(
            status_card,
            text="Deactivate Firewall",
            font=font(11, "bold"),
            height=32,
            corner_radius=7,
            fg_color=COLORS["accent_red_dark"],
            hover_color=COLORS["accent_red"],
            command=self.toggle_firewall,
        )
        self.sidebar_toggle_btn.pack(fill="x", padx=12, pady=(0, 12))

        # Simulation disclaimer label
        ctk.CTkLabel(
            sidebar,
            text="Simulation Mode Only\nNo OS network changes",
            font=font(10),
            text_color=COLORS["text_muted"],
            justify="center",
        ).pack(pady=(0, 10))

        # Exit Button
        exit_btn = ctk.CTkButton(
            sidebar,
            text="  Exit",
            font=font(13, "bold"),
            height=40,
            corner_radius=8,
            anchor="w",
            fg_color=COLORS["bg_card_alt"],
            hover_color=COLORS["accent_red_dark"],
            text_color=COLORS["accent_red"],
            command=self._handle_exit,
        )
        exit_btn.pack(fill="x", padx=14, pady=(0, 18))

    # ------------------------------------------------------------------
    # Page Container & Modules
    # ------------------------------------------------------------------
    def _build_pages(self) -> None:
        self.main_container = ctk.CTkFrame(self, fg_color=COLORS["bg_root"], corner_radius=0)
        self.main_container.grid(row=0, column=1, sticky="nsew")
        self.main_container.grid_rowconfigure(0, weight=1)
        self.main_container.grid_columnconfigure(0, weight=1)

        self.pages["dashboard"] = DashboardFrame(
            self.main_container,
            db=self.db,
            engine=self.engine,
            on_toggle_firewall=self.toggle_firewall,
            on_navigate=self.navigate_to,
        )
        self.pages["monitor"] = TrafficMonitorFrame(
            self.main_container,
            engine=self.engine,
            on_data_changed=self.refresh_all_views,
            on_toggle_firewall=self.toggle_firewall,
        )
        self.pages["rules"] = FirewallRulesFrame(
            self.main_container,
            db=self.db,
            on_data_changed=self.refresh_all_views,
        )
        self.pages["logs"] = TrafficLogsFrame(
            self.main_container,
            db=self.db,
            on_data_changed=self.refresh_all_views,
        )
        self.pages["about"] = AboutFrame(self.main_container)

        for frame in self.pages.values():
            frame.grid(row=0, column=0, sticky="nsew")

    def navigate_to(self, page_key: str) -> None:
        """Switch visible module frame and highlight active sidebar button."""
        if page_key not in self.pages:
            return

        self.current_page_key = page_key
        page = self.pages[page_key]
        page.tkraise()

        # Refresh data-driven pages on visit
        if hasattr(page, "refresh"):
            page.refresh()

        for key, btn in self.nav_buttons.items():
            if key == page_key:
                btn.configure(
                    fg_color=COLORS["bg_active_nav"],
                    text_color=COLORS["accent_blue"],
                )
            else:
                btn.configure(
                    fg_color="transparent",
                    text_color=COLORS["text_secondary"],
                )

    def toggle_firewall(self) -> None:
        """Activate or deactivate the simulated firewall and update all UI indicators."""
        new_state = self.engine.toggle()
        self._update_sidebar_status()
        self.refresh_all_views()

        if new_state:
            messagebox.showinfo(
                "Firewall Activated",
                "Simulated firewall is now ACTIVE.\nTraffic checks will be evaluated against your security rules.",
            )
        else:
            messagebox.showwarning(
                "Firewall Deactivated",
                "Simulated firewall is now INACTIVE.\n"
                "Normal traffic evaluation is paused until you reactivate it.\n\n"
                "(Note: This is a simulation only and does not affect Windows Firewall.)",
            )

    def _update_sidebar_status(self) -> None:
        if self.engine.is_active:
            self.sidebar_status_lbl.configure(text="● ACTIVE", text_color=COLORS["accent_green"])
            self.sidebar_toggle_btn.configure(
                text="Deactivate Firewall",
                fg_color=COLORS["accent_red_dark"],
                hover_color=COLORS["accent_red"],
            )
        else:
            self.sidebar_status_lbl.configure(text="● INACTIVE", text_color=COLORS["accent_amber"])
            self.sidebar_toggle_btn.configure(
                text="Activate Firewall",
                fg_color=COLORS["accent_green"],
                hover_color=COLORS["accent_green_bright"],
            )

    def refresh_all_views(self) -> None:
        """Keep Dashboard, Monitor, Rules, and Logs synchronized with SQLite."""
        self._update_sidebar_status()
        for key in ("dashboard", "monitor", "rules", "logs"):
            page = self.pages.get(key)
            if page is not None and hasattr(page, "refresh"):
                page.refresh()

    def _handle_exit(self) -> None:
        if messagebox.askyesno(
            "Exit Application",
            "Are you sure you want to close the Firewall Simulation System?",
        ):
            self.destroy()


def main() -> None:
    app = FirewallApp()
    app.mainloop()


if __name__ == "__main__":
    main()
