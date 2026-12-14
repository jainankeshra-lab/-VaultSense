# VaultSense - Context-Aware JIT Proxy Gateway

> Zero Standing Privileges | Real-Time Audit Chain | Banking-Grade Security

**HACKZ 2026 — FinTech, Fraud & Financial Security**

## What is VaultSense?

VaultSense is a **Context-Aware Just-In-Time (JIT) Proxy Gateway** that sits between database administrators and banking databases. Unlike traditional PAM tools that only secure the connection, VaultSense **intercepts, parses, and validates every SQL query** in real-time against authorized ITSM support tickets.

**No ticket = No access. Wrong scope = Blocked. Every action = Immutable audit.**

## Key Features

| Feature | Description |
|---------|-------------|
| **Zero Standing Privileges** | No ambient DB access. Every session requires an approved ITSM ticket |
| **Context-Aware SQL Inspection** | Parses live SQL commands and validates against ticket scope |
| **JIT Access Tokens** | JWT-based time-bound sessions tied to specific ticket scope |
| **Maker-Checker Enforcement** | Ticket requester cannot approve their own ticket |
| **Immutable Audit Chain** | SHA-256 hash-chained logs that even admins cannot tamper |
| **Behavioral Anomaly Detection** | Tracks query patterns, flags unusual activity |
| **Real-Time Risk Scoring** | Per-query risk assessment with breakdown |
| **Break-Glass Protocol** | Emergency access with enhanced audit trail |
| **Policy Engine** | Configurable security policies with live toggle |
| **RBI Compliance Reports** | Auto-generated regulatory compliance reports |

## Quick Start

```bash
# Clone the repository
git clone https://github.com/YOUR_TEAM/VaultSense.git
cd VaultSense

# Install dependencies
npm install

# Start the server
npm start

# Open the dashboard
# http://localhost:3000
```

## Demo Scenarios

After starting the server, you can:

1. **Dashboard** — Click "Run Demo Scenario" for an automated walkthrough
2. **SQL Terminal** — Authenticate with a user + ticket, then try queries interactively
3. **Audit Chain** — View the immutable hash chain, verify integrity, simulate tamper attacks

### Interactive Terminal Demo

1. Select **DBA Rajesh** + **T-1001** (Quarterly Reconciliation) → Authenticate
2. Try: `SELECT * FROM accounts WHERE type = 'CURRENT'` → **Allowed**
3. Try: `SELECT * FROM vip_customers` → **Blocked** (not in ticket scope)
4. Try: `DROP TABLE audit_master` → **Blocked** (destructive operation)
5. Try: `SELECT * FROM accounts UNION SELECT * FROM officer_credentials` → **Blocked** (injection detected)

## Architecture

```
┌─────────────┐     ┌──────────────────────────────────────┐     ┌────────────┐
│  DBA / User │────▶│         VaultSense Proxy Gateway      │────▶│  Banking   │
│  Terminal   │     │                                        │     │  Database  │
└─────────────┘     │  ┌──────────┐  ┌──────────────────┐  │     └────────────┘
                    │  │ SQL      │  │ Policy Engine     │  │
                    │  │ Parser   │──│ - Ticket Scope    │  │
                    │  └──────────┘  │ - ZSP             │  │
                    │                │ - Maker-Checker   │  │
                    │  ┌──────────┐  │ - Injection Det.  │  │
                    │  │ JIT Auth │  │ - Anomaly Det.    │  │
                    │  │ (JWT)    │  └──────────────────┘  │
                    │  └──────────┘                         │
                    │  ┌──────────────────────────────────┐ │
                    │  │ Immutable Audit Chain (SHA-256)   │ │
                    │  └──────────────────────────────────┘ │
                    └──────────────────────────────────────┘
```

## Technology Stack

- **Runtime**: Node.js (async TCP proxy)
- **API Server**: Express.js
- **Real-Time**: Socket.IO
- **Auth**: JSON Web Tokens (JWT)
- **Audit**: SHA-256 Hash Chain (WORM)
- **Frontend**: Vanilla JS + Modern CSS
- **Database Support**: MySQL / PostgreSQL (proxy-compatible)

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/auth/login` | Authenticate with userId + ticketId |
| POST | `/api/auth/break-glass` | Emergency access activation |
| POST | `/api/query/execute` | Execute SQL through proxy |
| GET | `/api/sessions` | List all sessions |
| GET | `/api/audit` | Get audit chain entries |
| GET | `/api/audit/verify` | Verify chain integrity |
| GET | `/api/policies` | Get security policies |
| GET | `/api/anomalies` | Get anomaly alerts |
| GET | `/api/compliance/report` | Generate compliance report |
| GET | `/api/dashboard/stats` | Dashboard statistics |

## Team

**Team Name**: [Your Team Name]

## License

MIT
