"""
modules/firewall_rules.py
-------------------------
Firewall Rules Management page backed by SQLite (`firewall_rules` table).

Features:
- View all rules in a dark styled table (Rule ID, Source IP, Destination Port,
  Protocol, Action, Description)
- Add new rules with strict validation
- Edit existing rules in-place
- Delete selected rules with confirmation
- Reset to the 6 original default rules with confirmation
- Clear rule priority banner
"""

import tkinter as tk
from tkinter import messagebox, ttk
from typing import Callable, Optional

import customtkinter as ctk

from database import DatabaseManager
from firewall_engine import (
    validate_action,
    validate_port,
    validate_protocol,
    validate_rule_source_ip,
)
from theme import COLORS, apply_row_tags, font


class FirewallRulesFrame(ctk.CTkFrame):
    """CRUD management console for simulated firewall security rules."""

    def __init__(
        self,
        master,
        db: DatabaseManager,
        on_data_changed: Callable[[], None],
    ) -> None:
        super().__init__(master, fg_color="transparent")
        self.db = db
        self.on_data_changed = on_data_changed
        self._editing_rule_id: Optional[int] = None

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)

        self._build_header()
        self._build_form_card()
        self._build_table_card()
        self.refresh()

    def _build_header(self) -> None:
        header = ctk.CTkFrame(self, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(20, 12))
        header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            header,
            text="Firewall Rules Management",
            font=font(24, "bold"),
            text_color=COLORS["text_primary"],
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            header,
            text="Configure persistent packet-filtering rules stored in SQLite",
            font=font(12),
            text_color=COLORS["text_secondary"],
        ).grid(row=1, column=0, sticky="w", pady=(2, 0))

        # Priority badge
        priority_badge = ctk.CTkLabel(
            header,
            text="Priority:  BLOCK  >  ALLOW  >  DEFAULT DENY",
            font=font(11, "bold"),
            text_color=COLORS["accent_blue"],
            fg_color=COLORS["bg_card"],
            corner_radius=8,
            padx=12,
            pady=6,
        )
        priority_badge.grid(row=0, column=1, rowspan=2, sticky="e")

    def _build_form_card(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        card.grid(row=1, column=0, sticky="ew", padx=24, pady=(0, 14))

        top_row = ctk.CTkFrame(card, fg_color="transparent")
        top_row.pack(fill="x", padx=20, pady=(14, 10))

        self.form_title_lbl = ctk.CTkLabel(
            top_row,
            text="Add New Firewall Rule",
            font=font(15, "bold"),
            text_color=COLORS["text_primary"],
        )
        self.form_title_lbl.pack(side="left")

        ctk.CTkLabel(
            top_row,
            text="Tip: Use ANY for wildcard Source IP or Port; CIDR subnets like 192.168.1.0/24 are also supported.",
            font=font(11),
            text_color=COLORS["text_muted"],
        ).pack(side="right")

        fields_row = ctk.CTkFrame(card, fg_color="transparent")
        fields_row.pack(fill="x", padx=20, pady=(0, 10))
        fields_row.grid_columnconfigure(0, weight=2)
        fields_row.grid_columnconfigure(1, weight=1)
        fields_row.grid_columnconfigure(2, weight=1)
        fields_row.grid_columnconfigure(3, weight=1)
        fields_row.grid_columnconfigure(4, weight=3)

        # Source IP
        self._field_label(fields_row, 0, "Source IP / CIDR")
        self.src_entry = ctk.CTkEntry(
            fields_row,
            placeholder_text="ANY or 192.168.1.10",
            height=36,
            corner_radius=7,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            font=font(12, mono=True),
        )
        self.src_entry.grid(row=1, column=0, sticky="ew", padx=(0, 10))
        self.src_entry.insert(0, "ANY")

        # Destination Port
        self._field_label(fields_row, 1, "Dest. Port")
        self.port_entry = ctk.CTkEntry(
            fields_row,
            placeholder_text="e.g., 80 or ANY",
            height=36,
            corner_radius=7,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            font=font(12, mono=True),
        )
        self.port_entry.grid(row=1, column=1, sticky="ew", padx=(0, 10))

        # Protocol
        self._field_label(fields_row, 2, "Protocol")
        self.proto_var = ctk.StringVar(value="TCP")
        self.proto_menu = ctk.CTkOptionMenu(
            fields_row,
            values=["TCP", "UDP", "ANY"],
            variable=self.proto_var,
            height=36,
            corner_radius=7,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["accent_blue_dark"],
            button_hover_color=COLORS["accent_blue"],
            dropdown_fg_color=COLORS["bg_card"],
            font=font(12, "bold"),
        )
        self.proto_menu.grid(row=1, column=2, sticky="ew", padx=(0, 10))

        # Action
        self._field_label(fields_row, 3, "Action")
        self.action_var = ctk.StringVar(value="ALLOW")
        self.action_menu = ctk.CTkOptionMenu(
            fields_row,
            values=["ALLOW", "BLOCK"],
            variable=self.action_var,
            height=36,
            corner_radius=7,
            fg_color=COLORS["bg_input"],
            button_color=COLORS["border_strong"],
            button_hover_color=COLORS["accent_blue_dark"],
            dropdown_fg_color=COLORS["bg_card"],
            font=font(12, "bold"),
        )
        self.action_menu.grid(row=1, column=3, sticky="ew", padx=(0, 10))

        # Description
        self._field_label(fields_row, 4, "Description (Optional)")
        self.desc_entry = ctk.CTkEntry(
            fields_row,
            placeholder_text="Short note about this rule...",
            height=36,
            corner_radius=7,
            fg_color=COLORS["bg_input"],
            border_color=COLORS["border_strong"],
            font=font(12),
        )
        self.desc_entry.grid(row=1, column=4, sticky="ew")

        # Form Buttons Row
        btn_row = ctk.CTkFrame(card, fg_color="transparent")
        btn_row.pack(fill="x", padx=20, pady=(2, 16))

        self.save_btn = ctk.CTkButton(
            btn_row,
            text="+  ADD RULE",
            font=font(12, "bold"),
            height=36,
            width=150,
            corner_radius=8,
            fg_color=COLORS["accent_green"],
            hover_color=COLORS["accent_green_bright"],
            command=self._handle_save_rule,
        )
        self.save_btn.pack(side="left", padx=(0, 8))

        self.cancel_edit_btn = ctk.CTkButton(
            btn_row,
            text="Cancel Edit",
            font=font(12),
            height=36,
            width=110,
            corner_radius=8,
            fg_color=COLORS["bg_card_alt"],
            hover_color=COLORS["bg_hover"],
            border_width=1,
            border_color=COLORS["border_strong"],
            command=self._reset_form,
        )
        # Only visible while editing
        self.cancel_edit_btn.pack_forget()

        self.rule_count_badge = ctk.CTkLabel(
            btn_row,
            text="0 Rules Configured",
            font=font(11, "bold"),
            text_color=COLORS["text_secondary"],
        )
        self.rule_count_badge.pack(side="right")

    def _field_label(self, parent, col: int, text: str) -> None:
        ctk.CTkLabel(
            parent,
            text=text,
            font=font(11, "bold"),
            text_color=COLORS["text_secondary"],
        ).grid(row=0, column=col, sticky="w", pady=(0, 4))

    def _build_table_card(self) -> None:
        card = ctk.CTkFrame(
            self,
            fg_color=COLORS["bg_card"],
            corner_radius=12,
            border_width=1,
            border_color=COLORS["border"],
        )
        card.grid(row=2, column=0, sticky="nsew", padx=24, pady=(0, 20))

        toolbar = ctk.CTkFrame(card, fg_color="transparent")
        toolbar.pack(fill="x", padx=18, pady=(14, 10))

        ctk.CTkLabel(
            toolbar,
            text="Active Firewall Rules",
            font=font(15, "bold"),
            text_color=COLORS["text_primary"],
        ).pack(side="left")

        ctk.CTkButton(
            toolbar,
            text="Reset Defaults",
            font=font(11, "bold"),
            height=32,
            corner_radius=7,
            fg_color=COLORS["bg_card_alt"],
            hover_color=COLORS["bg_hover"],
            border_width=1,
            border_color=COLORS["border_strong"],
            command=self._handle_reset_defaults,
        ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            toolbar,
            text="Delete Selected",
            font=font(11, "bold"),
            height=32,
            corner_radius=7,
            fg_color=COLORS["accent_red_dark"],
            hover_color=COLORS["accent_red"],
            command=self._handle_delete_rule,
        ).pack(side="right", padx=(8, 0))

        ctk.CTkButton(
            toolbar,
            text="Edit Selected",
            font=font(11, "bold"),
            height=32,
            corner_radius=7,
            fg_color=COLORS["accent_blue_dark"],
            hover_color=COLORS["accent_blue"],
            command=self._handle_load_selected_for_edit,
        ).pack(side="right")

        tree_frame = tk.Frame(card, bg=COLORS["bg_card"])
        tree_frame.pack(fill="both", expand=True, padx=14, pady=(0, 14))

        columns = ("id", "source_ip", "destination_port", "protocol", "action", "description")
        self.rules_tree = ttk.Treeview(
            tree_frame,
            columns=columns,
            show="headings",
            style="Cyber.Treeview",
            selectmode="browse",
        )

        headings = {
            "id": ("Rule ID", 80, "center"),
            "source_ip": ("Source IP", 160, "center"),
            "destination_port": ("Destination Port", 130, "center"),
            "protocol": ("Protocol", 100, "center"),
            "action": ("Action", 110, "center"),
            "description": ("Description", 340, "w"),
        }
        for col, (text, width, anchor) in headings.items():
            self.rules_tree.heading(col, text=text, anchor=anchor)
            self.rules_tree.column(col, width=width, minwidth=70, anchor=anchor, stretch=(col == "description"))

        v_scroll = ttk.Scrollbar(
            tree_frame,
            orient="vertical",
            command=self.rules_tree.yview,
            style="Cyber.Vertical.TScrollbar",
        )
        self.rules_tree.configure(yscrollcommand=v_scroll.set)
        self.rules_tree.pack(side="left", fill="both", expand=True)
        v_scroll.pack(side="right", fill="y")

        apply_row_tags(self.rules_tree)
        # Double-clicking a row loads it for editing
        self.rules_tree.bind("<Double-1>", lambda _e: self._handle_load_selected_for_edit())

    # ------------------------------------------------------------------
    # CRUD Handlers
    # ------------------------------------------------------------------
    def _handle_save_rule(self) -> None:
        ok, src_val = validate_rule_source_ip(self.src_entry.get())
        if not ok:
            messagebox.showerror("Invalid Source IP", src_val)
            return

        ok, port_val = validate_port(self.port_entry.get(), allow_any=True)
        if not ok:
            messagebox.showerror("Invalid Destination Port", port_val)
            return

        ok, proto_val = validate_protocol(self.proto_var.get(), allow_any=True)
        if not ok:
            messagebox.showerror("Invalid Protocol", proto_val)
            return

        ok, action_val = validate_action(self.action_var.get())
        if not ok:
            messagebox.showerror("Invalid Action", action_val)
            return

        desc_val = self.desc_entry.get().strip()

        if self._editing_rule_id is None:
            new_id = self.db.add_rule(src_val, port_val, proto_val, action_val, desc_val)
            messagebox.showinfo(
                "Rule Added",
                f"Firewall Rule #{new_id} ({action_val} {proto_val} port {port_val}) saved to database.",
            )
        else:
            rule_id = self._editing_rule_id
            updated = self.db.update_rule(rule_id, src_val, port_val, proto_val, action_val, desc_val)
            if updated:
                messagebox.showinfo("Rule Updated", f"Firewall Rule #{rule_id} has been updated successfully.")
            else:
                messagebox.showerror("Update Failed", f"Could not find Rule #{rule_id}.")

        self._reset_form()
        self.refresh()
        self.on_data_changed()

    def _handle_load_selected_for_edit(self) -> None:
        selection = self.rules_tree.selection()
        if not selection:
            messagebox.showwarning("No Rule Selected", "Please select a firewall rule from the table to edit.")
            return

        item = self.rules_tree.item(selection[0])
        values = item["values"]
        rule_id = int(values[0])
        rule = self.db.get_rule_by_id(rule_id)
        if not rule:
            messagebox.showerror("Error", "Selected rule was not found in the database.")
            return

        self._editing_rule_id = rule_id
        self.form_title_lbl.configure(text=f"Editing Firewall Rule #{rule_id}", text_color=COLORS["accent_blue"])
        self.save_btn.configure(text="✓  UPDATE RULE", fg_color=COLORS["accent_blue_dark"], hover_color=COLORS["accent_blue"])
        self.cancel_edit_btn.pack(side="left", padx=(0, 8), before=self.rule_count_badge)

        self.src_entry.delete(0, "end")
        self.src_entry.insert(0, str(rule["source_ip"]))
        self.port_entry.delete(0, "end")
        self.port_entry.insert(0, str(rule["destination_port"]))
        self.proto_var.set(str(rule["protocol"]))
        self.action_var.set(str(rule["action"]))
        self.desc_entry.delete(0, "end")
        self.desc_entry.insert(0, str(rule.get("description", "")))

    def _handle_delete_rule(self) -> None:
        selection = self.rules_tree.selection()
        if not selection:
            messagebox.showwarning("No Rule Selected", "Please select a firewall rule to delete.")
            return

        values = self.rules_tree.item(selection[0])["values"]
        rule_id = int(values[0])

        confirm = messagebox.askyesno(
            "Confirm Deletion",
            f"Are you sure you want to delete Firewall Rule #{rule_id}?\n"
            f"({values[4]} {values[3]} | Source: {values[1]} | Port: {values[2]})",
        )
        if not confirm:
            return

        if self.db.delete_rule(rule_id):
            if self._editing_rule_id == rule_id:
                self._reset_form()
            messagebox.showinfo("Rule Deleted", f"Firewall Rule #{rule_id} has been removed.")
            self.refresh()
            self.on_data_changed()

    def _handle_reset_defaults(self) -> None:
        confirm = messagebox.askyesno(
            "Reset Default Rules",
            "This will replace all current firewall rules with the 6 original default rules.\n\n"
            "Do you want to continue?",
        )
        if not confirm:
            return

        self.db.reset_default_rules()
        self._reset_form()
        messagebox.showinfo("Defaults Restored", "The 6 default firewall rules have been restored.")
        self.refresh()
        self.on_data_changed()

    def _reset_form(self) -> None:
        self._editing_rule_id = None
        self.form_title_lbl.configure(text="Add New Firewall Rule", text_color=COLORS["text_primary"])
        self.save_btn.configure(
            text="+  ADD RULE",
            fg_color=COLORS["accent_green"],
            hover_color=COLORS["accent_green_bright"],
        )
        self.cancel_edit_btn.pack_forget()

        self.src_entry.delete(0, "end")
        self.src_entry.insert(0, "ANY")
        self.port_entry.delete(0, "end")
        self.proto_var.set("TCP")
        self.action_var.set("ALLOW")
        self.desc_entry.delete(0, "end")

    def refresh(self) -> None:
        """Reload all rules from SQLite into the table."""
        for item in self.rules_tree.get_children():
            self.rules_tree.delete(item)

        rules = self.db.get_all_rules()
        for rule in rules:
            action = rule["action"].upper()
            tag = "allowed" if action == "ALLOW" else "blocked"
            self.rules_tree.insert(
                "",
                "end",
                values=(
                    rule["id"],
                    rule["source_ip"],
                    rule["destination_port"],
                    rule["protocol"],
                    action,
                    rule.get("description", ""),
                ),
                tags=(tag,),
            )

        self.rule_count_badge.configure(text=f"{len(rules)} Rules Configured")
