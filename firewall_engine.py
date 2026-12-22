"""
firewall_engine.py
------------------
Core packet-filtering simulation engine and input validation module.

IMPORTANT:
This is strictly an educational simulation. It does NOT modify Windows
Firewall settings or interact with live network interfaces.

Rule Priority Policy:
1. If the simulated firewall is INACTIVE, normal rule evaluation is paused
   and the request is logged with decision 'INACTIVE'.
2. Explicit BLOCK rules ALWAYS take precedence over ALLOW rules.
   Among matching BLOCK rules, the most specific rule matches first
   (exact IP > CIDR subnet > ANY, specific port > ANY, specific protocol > ANY).
3. Matching ALLOW rules are evaluated next (ordered by specificity).
4. If NO rule matches, the traffic is BLOCKED by default (Default-Deny policy).
"""

import ipaddress
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from database import DatabaseManager


VALID_PROTOCOLS = ("TCP", "UDP")
VALID_RULE_PROTOCOLS = ("TCP", "UDP", "ANY")
VALID_ACTIONS = ("ALLOW", "BLOCK")


@dataclass
class EvaluationResult:
    """Structured result returned after evaluating a traffic request."""

    decision: str          # 'ALLOWED', 'BLOCKED', or 'INACTIVE'
    reason: str
    matched_rule_id: Optional[int]
    firewall_active: bool
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    log_id: Optional[int] = None


# ---------------------------------------------------------------------------
# Validation Helpers
# ---------------------------------------------------------------------------
def validate_ip_address(value: str, field_name: str = "IP Address") -> Tuple[bool, str]:
    """Validate an IPv4 or IPv6 address string."""
    cleaned = value.strip()
    if not cleaned:
        return False, f"{field_name} cannot be empty."
    try:
        parsed = ipaddress.ip_address(cleaned)
        return True, str(parsed)
    except ValueError:
        return False, f"Invalid {field_name}: '{cleaned}'. Use a valid IPv4/IPv6 address (e.g., 192.168.1.10)."


def validate_rule_source_ip(value: str) -> Tuple[bool, str]:
    """
    Validate a firewall rule's Source IP field.
    Accepts 'ANY', '*', a single IP address, or a CIDR subnet (e.g., 192.168.1.0/24).
    """
    cleaned = value.strip()
    if not cleaned or cleaned.upper() in ("ANY", "*"):
        return True, "ANY"
    try:
        if "/" in cleaned:
            network = ipaddress.ip_network(cleaned, strict=False)
            return True, str(network)
        addr = ipaddress.ip_address(cleaned)
        return True, str(addr)
    except ValueError:
        return (
            False,
            f"Invalid Source IP/CIDR: '{cleaned}'. Enter ANY, a valid IP (192.168.1.5), "
            "or a CIDR subnet (192.168.1.0/24).",
        )


def validate_port(value: str, allow_any: bool = False) -> Tuple[bool, str]:
    """Validate a destination port number (1 to 65535), optionally allowing 'ANY'."""
    cleaned = str(value).strip().upper()
    if not cleaned:
        return False, "Port number cannot be empty."
    if allow_any and cleaned in ("ANY", "*"):
        return True, "ANY"
    if not cleaned.isdigit():
        return False, f"Invalid port '{value}'. Enter a whole number between 1 and 65535."
    port_num = int(cleaned)
    if not (1 <= port_num <= 65535):
        return False, f"Port {port_num} is out of range. Valid ports are 1 to 65535."
    return True, str(port_num)


def validate_protocol(value: str, allow_any: bool = False) -> Tuple[bool, str]:
    """Validate network protocol (TCP/UDP, or ANY for rules)."""
    cleaned = value.strip().upper()
    allowed = VALID_RULE_PROTOCOLS if allow_any else VALID_PROTOCOLS
    if cleaned not in allowed:
        return False, f"Invalid protocol '{value}'. Choose one of: {', '.join(allowed)}."
    return True, cleaned


def validate_action(value: str) -> Tuple[bool, str]:
    """Validate firewall rule action (ALLOW or BLOCK)."""
    cleaned = value.strip().upper()
    if cleaned not in VALID_ACTIONS:
        return False, f"Invalid action '{value}'. Choose ALLOW or BLOCK."
    return True, cleaned


# ---------------------------------------------------------------------------
# Rule Matching Helpers
# ---------------------------------------------------------------------------
def _source_ip_matches(rule_src: str, packet_src: str) -> Tuple[bool, int]:
    """
    Check if a packet source IP matches a rule's source IP expression.
    Returns (is_match, specificity_score):
        2 = exact IP match
        1 = CIDR subnet match
        0 = ANY wildcard match
    """
    rule_src_norm = rule_src.strip().upper()
    if rule_src_norm in ("ANY", "*"):
        return True, 0

    try:
        pkt_ip = ipaddress.ip_address(packet_src)
        if "/" in rule_src:
            network = ipaddress.ip_network(rule_src, strict=False)
            return (pkt_ip in network), 1
        rule_ip = ipaddress.ip_address(rule_src)
        return (pkt_ip == rule_ip), 2
    except ValueError:
        return False, -1


def _port_matches(rule_port: str, packet_port: int) -> Tuple[bool, int]:
    """Check if destination port matches. Returns (is_match, specificity)."""
    rule_port_norm = str(rule_port).strip().upper()
    if rule_port_norm in ("ANY", "*"):
        return True, 0
    try:
        return (int(rule_port_norm) == int(packet_port)), 1
    except ValueError:
        return False, -1


def _protocol_matches(rule_proto: str, packet_proto: str) -> Tuple[bool, int]:
    """Check if protocol matches. Returns (is_match, specificity)."""
    rule_proto_norm = rule_proto.strip().upper()
    if rule_proto_norm in ("ANY", "*"):
        return True, 0
    return (rule_proto_norm == packet_proto.strip().upper()), 1


# ---------------------------------------------------------------------------
# Firewall Engine
# ---------------------------------------------------------------------------
class FirewallEngine:
    """
    Simulates stateful-style rule-based packet filtering backed by SQLite.
    """

    def __init__(self, db_manager: DatabaseManager) -> None:
        self.db = db_manager
        self.is_active: bool = True

    def activate(self) -> None:
        """Enable the simulated firewall."""
        self.is_active = True

    def deactivate(self) -> None:
        """Disable the simulated firewall (pauses normal rule evaluation)."""
        self.is_active = False

    def toggle(self) -> bool:
        """Toggle firewall state and return the new active boolean."""
        self.is_active = not self.is_active
        return self.is_active

    def get_status_label(self) -> str:
        """Return uppercase status text for UI badges."""
        return "ACTIVE" if self.is_active else "INACTIVE"

    def evaluate_traffic(
        self,
        source_ip: str,
        destination_ip: str,
        destination_port: str,
        protocol: str,
        record_log: bool = True,
    ) -> Tuple[bool, Optional[EvaluationResult], str]:
        """
        Validate inputs and evaluate a simulated traffic request.

        Returns:
            (success, EvaluationResult or None, error_message)
            - success=False indicates invalid user input (nothing is logged).
            - success=True indicates evaluation succeeded and was logged (if record_log=True).
        """
        # 1. Validate all input fields
        ok, src_result = validate_ip_address(source_ip, "Source IP Address")
        if not ok:
            return False, None, src_result

        ok, dst_result = validate_ip_address(destination_ip, "Destination IP Address")
        if not ok:
            return False, None, dst_result

        ok, port_result = validate_port(destination_port, allow_any=False)
        if not ok:
            return False, None, port_result
        port_int = int(port_result)

        ok, proto_result = validate_protocol(protocol, allow_any=False)
        if not ok:
            return False, None, proto_result

        # 2. Check if simulated firewall is active
        if not self.is_active:
            result = EvaluationResult(
                decision="INACTIVE",
                reason=(
                    "Firewall is currently INACTIVE. Normal rule evaluation was skipped; "
                    "activate the firewall to enforce security rules."
                ),
                matched_rule_id=None,
                firewall_active=False,
                source_ip=src_result,
                destination_ip=dst_result,
                destination_port=port_int,
                protocol=proto_result,
            )
            if record_log:
                result.log_id = self.db.log_traffic(
                    source_ip=result.source_ip,
                    destination_ip=result.destination_ip,
                    destination_port=result.destination_port,
                    protocol=result.protocol,
                    decision=result.decision,
                    reason=result.reason,
                    matched_rule_id=None,
                )
            return True, result, ""

        # 3. Fetch rules from SQLite and find all matching rules
        rules: List[Dict] = self.db.get_all_rules()
        matched_blocks: List[Tuple[int, int, Dict]] = []
        matched_allows: List[Tuple[int, int, Dict]] = []

        for rule in rules:
            src_ok, src_spec = _source_ip_matches(rule["source_ip"], src_result)
            port_ok, port_spec = _port_matches(rule["destination_port"], port_int)
            proto_ok, proto_spec = _protocol_matches(rule["protocol"], proto_result)

            if src_ok and port_ok and proto_ok:
                # Tuple used to pick the most specific match first, tie-breaking by lowest ID
                specificity = src_spec * 10 + port_spec * 3 + proto_spec
                entry = (specificity, -int(rule["id"]), rule)
                if rule["action"].upper() == "BLOCK":
                    matched_blocks.append(entry)
                else:
                    matched_allows.append(entry)

        # 4. Apply strict rule priority:
        #    Explicit BLOCK > Explicit ALLOW > Default BLOCK (Implicit Deny)
        if matched_blocks:
            matched_blocks.sort(reverse=True)
            best_rule = matched_blocks[0][2]
            desc = f" ({best_rule['description']})" if best_rule.get("description") else ""
            reason = (
                f"Matched explicit BLOCK Rule #{best_rule['id']}: "
                f"Source={best_rule['source_ip']}, Port={best_rule['destination_port']}, "
                f"Protocol={best_rule['protocol']}{desc}. "
                "Explicit BLOCK rules take priority over ALLOW rules."
            )
            decision = "BLOCKED"
            matched_id: Optional[int] = int(best_rule["id"])

        elif matched_allows:
            matched_allows.sort(reverse=True)
            best_rule = matched_allows[0][2]
            desc = f" ({best_rule['description']})" if best_rule.get("description") else ""
            reason = (
                f"Matched ALLOW Rule #{best_rule['id']}: "
                f"Source={best_rule['source_ip']}, Port={best_rule['destination_port']}, "
                f"Protocol={best_rule['protocol']}{desc}."
            )
            decision = "ALLOWED"
            matched_id = int(best_rule["id"])

        else:
            reason = (
                f"No matching rule found for {proto_result} traffic from {src_result} "
                f"to {dst_result}:{port_int}. Blocked by default (Default-Deny Policy)."
            )
            decision = "BLOCKED"
            matched_id = None

        result = EvaluationResult(
            decision=decision,
            reason=reason,
            matched_rule_id=matched_id,
            firewall_active=True,
            source_ip=src_result,
            destination_ip=dst_result,
            destination_port=port_int,
            protocol=proto_result,
        )

        # 5. Persist every traffic check attempt to SQLite
        if record_log:
            result.log_id = self.db.log_traffic(
                source_ip=result.source_ip,
                destination_ip=result.destination_ip,
                destination_port=result.destination_port,
                protocol=result.protocol,
                decision=result.decision,
                reason=result.reason,
                matched_rule_id=result.matched_rule_id,
            )

        return True, result, ""
