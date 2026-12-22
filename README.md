# Firewall Simulation and Network Traffic Filtering System

A modern, Python-based desktop cybersecurity dashboard simulating how a packet-filtering firewall inspects network traffic and allows or blocks connection requests based on persistent security rules.

> **Safe Simulation Disclaimer:** This application is strictly an educational desktop simulation built for a college-level Cryptography and Network Security ABA project. It **does not** modify Windows Firewall settings, capture real packets, or interfere with your network connection.

---

## Key Features

- **Modern Dark Cybersecurity GUI:** Deep navy/black theme with electric blue, emerald green, crimson red, and amber status highlights built using **CustomTkinter**.
- **Security Operations Dashboard:**
  - Live KPI cards: **Total Traffic Requests**, **Allowed Connections**, **Blocked Connections**, and **Firewall Status** (`ACTIVE` / `INACTIVE`).
  - Embedded **Matplotlib** donut/pie chart showing allowed vs. blocked traffic distribution.
  - Rule summary card and **Recent Traffic Activity** table.
- **Traffic Monitoring Module:**
  - Validate and test Source IP, Destination IP, Destination Port (`1–65535`), and Protocol (`TCP` / `UDP`).
  - Prominent **`CHECK TRAFFIC`** button with color-coded decision banner (`ALLOWED` / `BLOCKED` / `INACTIVE`) and detailed explanation.
  - Quick Demo Preset buttons for effortless live presentations (HTTP 80, HTTPS 443, SSH 22, Telnet 23, FTP 21, Unmatched 8080).
- **Firewall Rules Management (SQLite CRUD):**
  - Pre-seeded with 6 default security rules when the database is empty.
  - Add new rules, edit existing rules, delete rules (with confirmation), and reset defaults.
  - Supports `ANY`, single IP addresses, and CIDR subnets (e.g., `192.168.1.0/24`).
- **Clear Rule Priority Policy:**
  1. **Explicit `BLOCK` rules** always take highest precedence over `ALLOW` rules.
  2. **Explicit `ALLOW` rules** permit matching authorized traffic.
  3. **Default-Deny (`BLOCK`)** applies automatically when no rule matches.
  4. When the firewall is **INACTIVE**, normal rule evaluation is paused and attempts are logged as `INACTIVE`.
- **Traffic Logs & Audit History:**
  - Every traffic check attempt is saved in SQLite (`traffic_logs` table).
  - Real-time search across IPs, ports, protocols, decisions, timestamps, and reasons.
  - Filter by `ALL`, `ALLOWED`, `BLOCKED`, or `INACTIVE`.
  - Clear Logs option with confirmation dialog.
- **About Project Page:** Built-in documentation covering project title, description, objective, technologies, working principle, and firewall applications.

---

## Project Folder Structure

```text
firewall_simulation/
├── main.py                  # Application entry point & sidebar navigation shell
├── database.py              # SQLite schema, default rules seeding & CRUD helpers
├── firewall_engine.py       # Validation & priority-based packet-filtering engine
├── theme.py                 # Shared dark cybersecurity palette, fonts & Treeview theme
├── requirements.txt         # Python dependencies
├── README.md                # Setup and demonstration instructions
│
├── modules/
│   ├── __init__.py
│   ├── dashboard.py         # KPI cards, Matplotlib pie chart & recent traffic table
│   ├── traffic_monitor.py   # Packet input form, presets & inspection decision panel
│   ├── firewall_rules.py    # Add / edit / delete / reset firewall rules UI
│   ├── traffic_logs.py      # Searchable & filterable SQLite audit log viewer
│   └── about.py             # Project documentation & working principle
│
├── database/
│   └── firewall.db          # Auto-created SQLite database on first launch
│
└── assets/
    └── shield_icon.png      # Application shield icon
```

---

## Default Firewall Rules

Inserted automatically when `firewall_rules` is empty:

| Rule ID | Source IP | Dest. Port | Protocol | Action | Description |
| :---: | :---: | :---: | :---: | :---: | :--- |
| 1 | ANY | 80 | TCP | ALLOW | Allow HTTP web traffic |
| 2 | ANY | 443 | TCP | ALLOW | Allow HTTPS secure web traffic |
| 3 | ANY | 22 | TCP | ALLOW | Allow SSH remote administration |
| 4 | ANY | 23 | TCP | BLOCK | Block insecure Telnet traffic (TCP) |
| 5 | ANY | 21 | TCP | BLOCK | Block unencrypted FTP traffic |
| 6 | ANY | 23 | UDP | BLOCK | Block insecure Telnet traffic (UDP) |

---

## Installation & Running Instructions

### 1. Prerequisites
- **Python 3.10+** (includes `tkinter` and `sqlite3` on Windows)

### 2. Navigate to the project folder
```powershell
cd d:\Cryptography\firewall_simulation
```

### 3. Install dependencies
```powershell
py -3 -m pip install -r requirements.txt
```
*(Or use `python -m pip install -r requirements.txt` if `python` is mapped in your PATH.)*

### 4. Run the application
```powershell
py -3 main.py
```

The `database/firewall.db` database and both tables (`firewall_rules` and `traffic_logs`) are created automatically on startup.

---

## Recommended Demonstration Test Cases

1. **TCP Port 80** (`192.168.1.10` → `93.184.216.34`, Port `80`, `TCP`) → **ALLOWED** (Rule #1)
2. **TCP Port 443** (`192.168.1.15` → `142.250.183.78`, Port `443`, `TCP`) → **ALLOWED** (Rule #2)
3. **TCP Port 23** (`192.168.1.25` → `10.0.0.12`, Port `23`, `TCP`) → **BLOCKED** (Rule #4)
4. **TCP Port 21** (`172.16.0.8` → `10.0.0.20`, Port `21`, `TCP`) → **BLOCKED** (Rule #5)
5. **Unmatched Connection** (`192.168.1.50` → `10.0.0.99`, Port `8080`, `TCP`) → **BLOCKED by default** (Default-Deny)
6. **Deactivated Firewall:** Click **Deactivate Firewall**, then re-check TCP Port `80` → clearly shows **FIREWALL INACTIVE** and skips normal rule evaluation.
