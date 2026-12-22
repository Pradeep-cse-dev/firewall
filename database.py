"""
database.py
-----------
SQLite database layer for the Firewall Simulation and Network Traffic
Filtering System.

Manages two tables inside `database/firewall.db`:
1. firewall_rules : Persistent security rules (ALLOW / BLOCK)
2. traffic_logs   : Audit trail of every simulated traffic check attempt

The database directory, file, tables, and default rules are created
automatically when the application starts.
"""

import os
import sqlite3
from datetime import datetime
from typing import Dict, List, Optional, Tuple


# Default path relative to this project directory
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_DIR = os.path.join(BASE_DIR, "database")
DB_PATH = os.path.join(DB_DIR, "firewall.db")


# Six mandatory default firewall rules inserted when the rules table is empty
DEFAULT_RULES: List[Tuple[str, str, str, str, str]] = [
    ("ANY", "80", "TCP", "ALLOW", "Allow HTTP web traffic"),
    ("ANY", "443", "TCP", "ALLOW", "Allow HTTPS secure web traffic"),
    ("ANY", "22", "TCP", "ALLOW", "Allow SSH remote administration"),
    ("ANY", "23", "TCP", "BLOCK", "Block insecure Telnet traffic (TCP)"),
    ("ANY", "21", "TCP", "BLOCK", "Block unencrypted FTP traffic"),
    ("ANY", "23", "UDP", "BLOCK", "Block insecure Telnet traffic (UDP)"),
]


class DatabaseManager:
    """Handles all SQLite persistence operations safely."""

    def __init__(self, db_path: str = DB_PATH) -> None:
        self.db_path = db_path
        # Ensure the database folder exists before connecting
        db_folder = os.path.dirname(os.path.abspath(self.db_path))
        os.makedirs(db_folder, exist_ok=True)
        self.initialize_database()

    def _connect(self) -> sqlite3.Connection:
        """Open a SQLite connection with dictionary-like row access."""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def initialize_database(self) -> None:
        """Create required tables and seed default rules if empty."""
        with self._connect() as conn:
            cursor = conn.cursor()

            # Table 1: firewall_rules
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS firewall_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source_ip TEXT NOT NULL DEFAULT 'ANY',
                    destination_port TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    action TEXT NOT NULL CHECK(action IN ('ALLOW', 'BLOCK')),
                    description TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                )
                """
            )

            # Table 2: traffic_logs
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS traffic_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    destination_ip TEXT NOT NULL,
                    destination_port INTEGER NOT NULL,
                    protocol TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    matched_rule_id INTEGER
                )
                """
            )

            # Insert default firewall rules only when the table is empty
            cursor.execute("SELECT COUNT(*) FROM firewall_rules")
            rule_count = cursor.fetchone()[0]
            if rule_count == 0:
                self._insert_default_rules(cursor)

            conn.commit()

    def _insert_default_rules(self, cursor: sqlite3.Cursor) -> None:
        """Insert the 6 default simulation rules using the current timestamp."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        cursor.executemany(
            """
            INSERT INTO firewall_rules
                (source_ip, destination_port, protocol, action, description, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            [
                (src_ip, port, proto, action, desc, now)
                for src_ip, port, proto, action, desc in DEFAULT_RULES
            ],
        )

    def reset_default_rules(self) -> None:
        """Replace all existing rules with the original 6 default rules."""
        with self._connect() as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM firewall_rules")
            cursor.execute("DELETE FROM sqlite_sequence WHERE name='firewall_rules'")
            self._insert_default_rules(cursor)
            conn.commit()

    # ------------------------------------------------------------------
    # Firewall Rules CRUD
    # ------------------------------------------------------------------
    def get_all_rules(self) -> List[Dict]:
        """Return all firewall rules ordered by Rule ID ascending."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, source_ip, destination_port, protocol, action, description, created_at
                FROM firewall_rules
                ORDER BY id ASC
                """
            ).fetchall()
            return [dict(row) for row in rows]

    def get_rule_by_id(self, rule_id: int) -> Optional[Dict]:
        """Fetch a single firewall rule by its primary key ID."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, source_ip, destination_port, protocol, action, description, created_at
                FROM firewall_rules
                WHERE id = ?
                """,
                (rule_id,),
            ).fetchone()
            return dict(row) if row else None

    def add_rule(
        self,
        source_ip: str,
        destination_port: str,
        protocol: str,
        action: str,
        description: str = "",
    ) -> int:
        """Insert a new firewall rule and return its generated Rule ID."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO firewall_rules
                    (source_ip, destination_port, protocol, action, description, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    source_ip.strip().upper() if source_ip.strip().upper() == "ANY" else source_ip.strip(),
                    str(destination_port).strip().upper(),
                    protocol.strip().upper(),
                    action.strip().upper(),
                    description.strip(),
                    now,
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def update_rule(
        self,
        rule_id: int,
        source_ip: str,
        destination_port: str,
        protocol: str,
        action: str,
        description: str = "",
    ) -> bool:
        """Update an existing firewall rule by ID. Returns True if updated."""
        with self._connect() as conn:
            cursor = conn.execute(
                """
                UPDATE firewall_rules
                SET source_ip = ?, destination_port = ?, protocol = ?, action = ?, description = ?
                WHERE id = ?
                """,
                (
                    source_ip.strip().upper() if source_ip.strip().upper() == "ANY" else source_ip.strip(),
                    str(destination_port).strip().upper(),
                    protocol.strip().upper(),
                    action.strip().upper(),
                    description.strip(),
                    rule_id,
                ),
            )
            conn.commit()
            return cursor.rowcount > 0

    def delete_rule(self, rule_id: int) -> bool:
        """Delete a firewall rule by its ID. Returns True if deleted."""
        with self._connect() as conn:
            cursor = conn.execute(
                "DELETE FROM firewall_rules WHERE id = ?",
                (rule_id,),
            )
            conn.commit()
            return cursor.rowcount > 0

    # ------------------------------------------------------------------
    # Traffic Logs Operations
    # ------------------------------------------------------------------
    def log_traffic(
        self,
        source_ip: str,
        destination_ip: str,
        destination_port: int,
        protocol: str,
        decision: str,
        reason: str,
        matched_rule_id: Optional[int] = None,
    ) -> int:
        """Record a traffic evaluation attempt in SQLite."""
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO traffic_logs
                    (timestamp, source_ip, destination_ip, destination_port, protocol, decision, reason, matched_rule_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    timestamp,
                    source_ip.strip(),
                    destination_ip.strip(),
                    int(destination_port),
                    protocol.strip().upper(),
                    decision.strip().upper(),
                    reason.strip(),
                    matched_rule_id,
                ),
            )
            conn.commit()
            return int(cursor.lastrowid)

    def get_traffic_logs(
        self,
        search_query: str = "",
        decision_filter: str = "ALL",
        limit: Optional[int] = None,
    ) -> List[Dict]:
        """
        Retrieve traffic logs ordered newest-first, supporting keyword search
        and decision filtering (ALL / ALLOWED / BLOCKED / INACTIVE).
        """
        query = """
            SELECT id, timestamp, source_ip, destination_ip, destination_port,
                   protocol, decision, reason, matched_rule_id
            FROM traffic_logs
            WHERE 1=1
        """
        params: List = []

        decision_filter = decision_filter.strip().upper()
        if decision_filter and decision_filter != "ALL":
            query += " AND UPPER(decision) = ?"
            params.append(decision_filter)

        search_query = search_query.strip()
        if search_query:
            pattern = f"%{search_query}%"
            query += """
                AND (
                    timestamp LIKE ?
                    OR source_ip LIKE ?
                    OR destination_ip LIKE ?
                    OR CAST(destination_port AS TEXT) LIKE ?
                    OR protocol LIKE ?
                    OR decision LIKE ?
                    OR reason LIKE ?
                )
            """
            params.extend([pattern] * 7)

        query += " ORDER BY id DESC"

        if limit is not None and limit > 0:
            query += " LIMIT ?"
            params.append(int(limit))

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(row) for row in rows]

    def clear_traffic_logs(self) -> int:
        """Delete all records from traffic_logs. Returns number of deleted rows."""
        with self._connect() as conn:
            cursor = conn.execute("DELETE FROM traffic_logs")
            conn.commit()
            return cursor.rowcount

    def get_statistics(self) -> Dict[str, int]:
        """Return aggregate dashboard counts from SQLite."""
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM traffic_logs").fetchone()[0]
            allowed = conn.execute(
                "SELECT COUNT(*) FROM traffic_logs WHERE UPPER(decision) = 'ALLOWED'"
            ).fetchone()[0]
            blocked = conn.execute(
                "SELECT COUNT(*) FROM traffic_logs WHERE UPPER(decision) = 'BLOCKED'"
            ).fetchone()[0]
            inactive = conn.execute(
                "SELECT COUNT(*) FROM traffic_logs WHERE UPPER(decision) = 'INACTIVE'"
            ).fetchone()[0]
            rules_count = conn.execute("SELECT COUNT(*) FROM firewall_rules").fetchone()[0]

            return {
                "total": int(total),
                "allowed": int(allowed),
                "blocked": int(blocked),
                "inactive": int(inactive),
                "rules_count": int(rules_count),
            }
