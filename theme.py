"""
theme.py
--------
Centralized design tokens, color palette, font definitions, and reusable
UI styling helpers for the Firewall Simulation and Network Traffic
Filtering System.

Theme: Dark cybersecurity SOC dashboard
- Deep black / navy background
- Electric blue & emerald green accents
- Crisp red alerts for blocked traffic
- Amber accents for inactive / warning states
"""

import tkinter as tk
from tkinter import ttk


# ---------------------------------------------------------------------------
# Color Palette
# ---------------------------------------------------------------------------
COLORS = {
    # Backgrounds
    "bg_root": "#060A13",          # Deepest midnight background
    "bg_sidebar": "#0A1020",       # Sidebar panel
    "bg_card": "#0F172A",          # Primary card surface
    "bg_card_alt": "#131D33",      # Slightly elevated card / inner panel
    "bg_input": "#0B1222",         # Entry & dropdown field fill
    "bg_hover": "#1B2945",         # Hover surface
    "bg_active_nav": "#162A4A",    # Active sidebar item

    # Borders
    "border": "#1E2D47",
    "border_strong": "#2B3F63",

    # Typography
    "text_primary": "#F1F5F9",     # Crisp white-slate
    "text_secondary": "#94A3B8",   # Muted slate
    "text_muted": "#64748B",       # Dim caption text

    # Semantic Accents
    "accent_blue": "#38BDF8",      # Electric cyan-blue
    "accent_blue_dark": "#0284C7",
    "accent_indigo": "#3B82F6",    # Royal blue
    "accent_green": "#10B981",     # Emerald (Allowed / Active)
    "accent_green_bright": "#22C55E",
    "accent_green_bg": "#062C22",
    "accent_red": "#EF4444",       # Crimson (Blocked / Danger)
    "accent_red_dark": "#B91C1C",
    "accent_red_bg": "#320D14",
    "accent_amber": "#F59E0B",     # Amber (Inactive / Warning)
    "accent_amber_bg": "#332208",
    "accent_purple": "#8B5CF6",
}


# ---------------------------------------------------------------------------
# Typography (Segoe UI on Windows with clean fallback)
# ---------------------------------------------------------------------------
FONT_FAMILY = "Segoe UI"
MONO_FAMILY = "Consolas"


def font(size: int = 13, weight: str = "normal", mono: bool = False) -> tuple:
    """Return a Tkinter/CustomTkinter font tuple."""
    family = MONO_FAMILY if mono else FONT_FAMILY
    return (family, size, weight)


# ---------------------------------------------------------------------------
# Treeview Dark Styling Helper
# ---------------------------------------------------------------------------
def configure_treeview_style(style_name: str = "Cyber.Treeview") -> None:
    """Apply a modern dark cybersecurity theme to ttk.Treeview widgets."""
    style = ttk.Style()
    # 'clam' allows complete control over background/header colors on Windows
    try:
        style.theme_use("clam")
    except tk.TclError:
        pass

    style.configure(
        style_name,
        background=COLORS["bg_card"],
        foreground=COLORS["text_primary"],
        fieldbackground=COLORS["bg_card"],
        bordercolor=COLORS["border"],
        borderwidth=0,
        rowheight=34,
        font=(FONT_FAMILY, 10),
    )

    style.configure(
        f"{style_name}.Heading",
        background=COLORS["bg_sidebar"],
        foreground=COLORS["accent_blue"],
        bordercolor=COLORS["border"],
        borderwidth=0,
        relief="flat",
        padding=(10, 9),
        font=(FONT_FAMILY, 10, "bold"),
    )

    style.map(
        f"{style_name}.Heading",
        background=[("active", COLORS["bg_hover"])],
        foreground=[("active", COLORS["text_primary"])],
    )

    style.map(
        style_name,
        background=[("selected", COLORS["bg_active_nav"])],
        foreground=[("selected", "#FFFFFF")],
    )

    # Dark scrollbar styling
    style.configure(
        "Cyber.Vertical.TScrollbar",
        background=COLORS["border_strong"],
        troughcolor=COLORS["bg_card"],
        bordercolor=COLORS["bg_card"],
        arrowcolor=COLORS["text_secondary"],
        relief="flat",
        width=10,
    )
    style.map(
        "Cyber.Vertical.TScrollbar",
        background=[("active", COLORS["accent_blue_dark"])],
    )

    style.configure(
        "Cyber.Horizontal.TScrollbar",
        background=COLORS["border_strong"],
        troughcolor=COLORS["bg_card"],
        bordercolor=COLORS["bg_card"],
        arrowcolor=COLORS["text_secondary"],
        relief="flat",
        width=10,
    )


def apply_row_tags(tree: ttk.Treeview) -> None:
    """Attach standard color-coded row tags for traffic decisions & rule actions."""
    tree.tag_configure(
        "even",
        background=COLORS["bg_card"],
        foreground=COLORS["text_primary"],
    )
    tree.tag_configure(
        "odd",
        background=COLORS["bg_card_alt"],
        foreground=COLORS["text_primary"],
    )
    tree.tag_configure(
        "allowed",
        background="#09231E",
        foreground="#6EE7B7",
    )
    tree.tag_configure(
        "blocked",
        background="#261017",
        foreground="#FCA5A5",
    )
    tree.tag_configure(
        "inactive",
        background="#261C0A",
        foreground="#FCD34D",
    )
