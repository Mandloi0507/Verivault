# Secure KYC Search System

> **Core Banking KYC Division — Privacy-Preserving Customer Verification Portal**
>
> Search encrypted customer records without decrypting the database — using Searchable Encryption, HMAC-SHA256 Token Indexing, Officer Two-Factor Authentication, and Audit Log Rotation.

---

## Overview

Traditional KYC systems store and search customer data in plaintext, exposing sensitive information to insider threats and database breaches. This system eliminates that risk entirely:

- **Data encrypted at rest** — all customer fields (name, phone, PAN, address) stored as AES-256 ciphertext
- **No plaintext search** — the database is never queried with raw text; search uses HMAC-SHA256 token hashes
- **Two-factor verification** — officers must provide both Name and Customer ID before any record is decrypted
- **Single-record decryption** — only the verified record is decrypted, never the entire table
- **Officer authentication** — security key hashed with SHA-256, session-based access control
- **Audit log rotation** — automatic archival prevents unlimited log growth and database degradation

---

## Tech Stack

| Component           | Technology              |
|----------------------|------------------------|
| Language             | Python 3.x             |
| Frontend             | Streamlit              |
| Database             | SQLite                 |
| Encryption           | AES-256 (Fernet)       |
| Secure Search        | HMAC-SHA256 Hashing    |
| Officer Auth         | SHA-256 Key Hashing    |
| Duplicate Detection  | RapidFuzz Similarity   |
| Secrets Management   | python-dotenv (.env)   |

---

## Project Structure

```
secure-kyc/
│
├── backend/                        # Core backend modules
│   ├── __init__.py                 # Package initializer
│   ├── config.py                   # Configuration & environment loader
│   ├── encryption.py               # AES (Fernet) encrypt / decrypt
│   ├── hashing.py                  # HMAC-SHA256 secure token hashing
│   ├── token_utils.py              # Name tokenization & hash generation
│   ├── validation.py               # Input validation (PAN, phone, name)
│   ├── database.py                 # SQLite schema, CRUD, officer auth
│   ├── search_engine.py            # Core search & registration orchestrator
│   ├── duplicate_detection.py      # Fuzzy duplicate identity flagging
│   ├── similarity.py               # RapidFuzz string similarity scoring
│   ├── rate_limiter.py             # Per-officer search rate limiting
│   └── audit_logger.py             # Audit trail logger with auto-rotation
│
├── ui/                             # Frontend
│   └── app.py                      # Core Banking KYC Division portal UI
│
├── customers.db                    # SQLite database (auto-created on first run)
├── .env                            # Secrets (encryption key, HMAC secret)
├── requirements.txt                # Python dependencies
└── README.md                       # This file
```

---

## File Descriptions

### Backend Modules

| File | Description |
|------|-------------|
| `config.py` | Loads environment variables from `.env`. Auto-generates a Fernet encryption key on first run and persists it. Exposes `ENCRYPTION_KEY`, `HMAC_SECRET_KEY`, rate limit configs, and DB path. |
| `encryption.py` | Provides `encrypt_field()` and `decrypt_field()` using AES-256 (Fernet symmetric encryption). All customer data passes through this before storage. |
| `hashing.py` | Provides `hmac_hash()` — computes a deterministic HMAC-SHA256 hash of a token using the secret key. Same input always produces the same hash, enabling searchable encryption. |
| `token_utils.py` | `tokenize_name()` splits a name into lowercase tokens. `hash_tokens()` hashes each token for index storage. |
| `validation.py` | Validates registration inputs: PAN format (`ABCDE1234F`), phone (10 digits), name (alphabetic + spaces), and non-empty address. |
| `database.py` | Manages SQLite schema creation (6 tables: `customers`, `token_index`, `audit_logs`, `audit_logs_archive`, `officers`, `rate_limit`). Provides sequential CIF ID generation, record insertion with token hashes, token-hash-based search, and officer authentication functions (`register_officer`, `authenticate_officer`, `officer_exists`). Security keys are hashed with SHA-256 before storage. |
| `search_engine.py` | Core orchestrator. Handles the full registration flow (validate → encrypt → tokenize → hash → store) and the secure search flow (rate-limit → tokenize → hash → match → verify CID → decrypt → mask). Contains data masking functions for phone, PAN, and address. |
| `duplicate_detection.py` | At registration time, compares a new customer name against existing decrypted names using fuzzy matching. Flags duplicates above 85% similarity threshold. |
| `similarity.py` | Thin wrapper around `rapidfuzz.fuzz.ratio()` for string similarity scoring (0–100). |
| `rate_limiter.py` | Tracks per-officer search attempts in the `rate_limit` table. Blocks searches exceeding the configured max attempts within the time window (default: 10 attempts per 60 seconds). |
| `audit_logger.py` | Logs every action (search, registration, authentication) to the `audit_logs` table. Implements **automatic log rotation**: when active logs exceed 5 records, the oldest 5 are archived to `audit_logs_archive`. No logs are permanently deleted. Provides `get_audit_logs()`, `get_archived_logs()`, and `get_audit_stats()`. |

### Frontend

| File | Description |
|------|-------------|
| `app.py` | Core Banking KYC Division portal built with Streamlit. Features a dark navy theme (#0B1420), fixed left vertical navigation, full-screen officer login gate, and four pages: **Officer Dashboard** (stats + recent activity), **Customer Registration** (encrypted onboarding form), **Secure Customer Search** (token-based matching with Verified/Candidate result cards), and **Audit Logs** (paginated 20/page with Active/Archived tabs and manual archive button). No emojis — clean banking typography using Inter font. Reusable render functions: `render_login()`, `render_sidebar()`, `render_dashboard()`, `render_registration()`, `render_search()`, `render_audit_logs()`. |

### Configuration & Data

| File | Description |
|------|-------------|
| `.env` | Stores `ENCRYPTION_KEY` (auto-generated Fernet key), `HMAC_SECRET_KEY`, `RATE_LIMIT_MAX`, and `RATE_LIMIT_WINDOW_SECONDS`. |
| `customers.db` | SQLite database (auto-created on first run). Contains only encrypted data — no plaintext. |
| `requirements.txt` | Python dependencies: `streamlit`, `cryptography`, `python-dotenv`, `rapidfuzz`. |

---

## Database Schema

### `customers` table
| Column       | Type    | Description                          |
|--------------|---------|--------------------------------------|
| record_id    | INTEGER | Primary key (auto-increment)         |
| customer_id  | TEXT    | Unique CIF ID (e.g., CIF00000001)   |
| enc_name     | TEXT    | AES-encrypted customer name          |
| enc_phone    | TEXT    | AES-encrypted phone number           |
| enc_pan      | TEXT    | AES-encrypted PAN number             |
| enc_address  | TEXT    | AES-encrypted address                |

### `token_index` table
| Column     | Type    | Description                       |
|------------|---------|-----------------------------------|
| token_hash | TEXT    | HMAC-SHA256 hash of a name token  |
| record_id  | INTEGER | FK → customers.record_id          |

### `audit_logs` table (active)
| Column        | Type     | Description                                         |
|---------------|----------|-----------------------------------------------------|
| log_id        | INTEGER  | Primary key (auto-increment)                        |
| officer_id    | TEXT     | Officer who performed the action                    |
| action_type   | TEXT     | SEARCH / REGISTRATION / AUTH_REGISTER / AUTH_FAILURE |
| search_query  | TEXT     | Query parameters or context                         |
| timestamp     | DATETIME | When the action occurred                            |
| result_status | TEXT     | SUCCESS / FAILURE / RATE_LIMITED / NO_MATCH          |

### `audit_logs_archive` table
| Column        | Type     | Description                                  |
|---------------|----------|----------------------------------------------|
| log_id        | INTEGER  | Primary key (preserved from active table)    |
| officer_id    | TEXT     | Officer who performed the action             |
| action_type   | TEXT     | Action type                                  |
| search_query  | TEXT     | Query parameters                             |
| timestamp     | DATETIME | Original timestamp                           |
| result_status | TEXT     | Result status                                |

> Logs are automatically moved from `audit_logs` to `audit_logs_archive` when active logs exceed 5 records. The oldest 5 records are archived per rotation cycle. No logs are permanently deleted.

### `officers` table
| Column     | Type | Description                                |
|------------|------|--------------------------------------------|
| officer_id | TEXT | Primary key (e.g., OFFICER001)             |
| key_hash   | TEXT | SHA-256 hash of the officer's security key |

> Security keys are never stored in plaintext. Authentication compares the SHA-256 hash of the input against the stored hash.

### `rate_limit` table
| Column            | Type     | Description                 |
|-------------------|----------|-----------------------------|
| officer_id        | TEXT     | Primary key                 |
| attempt_count     | INTEGER  | Attempts in current window  |
| last_attempt_time | DATETIME | Timestamp of last attempt   |

---

## Security Architecture

### Registration Flow
```
Input → Validate → Check Duplicates (fuzzy match) → Generate CIF ID
     → Encrypt all fields (AES-256) → Tokenize Name → Hash Tokens (HMAC-SHA256)
     → Store encrypted record + token hashes → Audit Log
```

### Search Flow
```
Name + CID → Rate Limit Check → Tokenize → Hash (HMAC-SHA256)
          → Match hashes in token_index → Get candidate record IDs
          → Verify CID exact match → Decrypt SINGLE record → Mask fields
          → Return masked result → Audit Log → Log Rotation Check
```

### Officer Authentication Flow
```
Officer ID + Security Key → Check if officer exists
  → If new: Hash key (SHA-256) → Store in officers table → Auto-register → Log AUTH_REGISTER
  → If exists: Hash input key → Compare with stored hash
     → Match: Log AUTH_SUCCESS → Grant session access
     → No match: Log AUTH_FAILURE → Deny access
```

### Audit Log Rotation Flow
```
New log entry inserted → Check active log count
  → If count > 5: Select oldest 5 records
     → Copy to audit_logs_archive (INSERT OR IGNORE)
     → Delete from audit_logs
  → Active table stays small, archive grows safely
```

### Data Masking Rules
| Field   | Input                | Masked Output          |
|---------|----------------------|------------------------|
| Phone   | `9876543210`         | `98******10`           |
| PAN     | `ABCDE1234F`         | `AB******4F`           |
| Address | `123 MG Road Indore` | `123 ***************`  |
| Name    | `Priyanka Mandloi`   | `Priyanka Mandloi` (never masked) |

---

## UI Features

### Bank-Grade Portal Design
- **Color Palette**: Primary #0B1420 (deep navy), Surface #162435, Accent #2ECC71 (green)
- **Typography**: Inter font via Google Fonts, uppercase labels, monospace values
- **Layout**: Fixed left vertical navigation + main content workspace
- **No emojis** — clean banking icon-style headings throughout

### Pages

| Page | Description |
|------|-------------|
| **Officer Login** | Full-screen authentication gate. Officer ID + password-type Security Key. First-time officers auto-registered. |
| **Officer Dashboard** | System stats (active/archived logs, total operations), quick access cards, recent activity table. |
| **Customer Registration** | Banking form with Full Name, Contact Number, PAN, Date of Birth, Address. Success shows "Entry Successfully Committed" card with generated CIF ID. Duplicate detection warnings displayed. |
| **Secure Customer Search** | Name + Customer ID inputs. Exact match shows "Verified Record Located" green banner. Partial match shows "Candidate Records Found" yellow warning. Results in styled cards with masked fields. |
| **Audit Logs** | Paginated (20 entries/page) with Previous/Next controls. Active Logs and Archived Logs sub-tabs. Manual "Archive Old Logs" button. Stats: active, archived, total counts. |

### Security Feedback
- **Rate limit exceeded**: Red banner — "Security Lock Triggered — Too Many Verification Attempts. Please wait 60 seconds."
- **Duplicate detected**: Yellow warning — "Potential Identity Duplication Detected"
- **Auth failure**: Error message — "Authentication Failed. Invalid credentials."

---

## Setup & Run

### 1. Install Dependencies
```powershell
cd "C:\Users\Priyanka Mandloi\.gemini\antigravity\scratch\secure-kyc"
python -m pip install -r requirements.txt
```

### 2. Run the Application
```powershell
python -m streamlit run ui/app.py
```

### 3. Open in Browser
Navigate to **http://localhost:8501**

> **Note:** The `.env` file auto-generates a Fernet encryption key on first run. The `customers.db` database is created automatically.

---

## Usage

### Officer Login
1. Open the application in the browser
2. Enter your **Officer ID** (e.g., `OFFICER001`)
3. Enter a **Security Key** (password — hashed, never stored in plaintext)
4. Click **Authenticate**
5. First-time officers are auto-registered on initial login

### Register a Customer
1. Navigate to **Customer Registration** from the left sidebar
2. Fill in: Full Name, Contact Number (10 digits), PAN (format `ABCDE1234F`), Address
3. Click **Commit Encrypted Record**
4. System encrypts all fields, generates a CIF ID, and stores token hashes
5. Green success card shows the generated Customer ID

### Search for a Customer
1. Navigate to **Secure Customer Search** from the left sidebar
2. Enter the customer's **name** (required)
3. Enter the **Customer ID** for exact verified match (recommended)
4. Click **Execute Secure Search**
5. Results display with masked sensitive fields inside styled cards

### View Audit Logs
1. Navigate to **Audit Logs** from the left sidebar
2. View active logs (paginated, 20 per page) or switch to Archived Logs tab
3. Use the **Archive Old Logs** button to manually trigger log rotation

### Exit Session
1. Click **Exit Session** in the left sidebar to log out
2. The session is cleared and officer is redirected to the login screen

---

## Security Constraints

- No plaintext fields are stored in the database
- No SQL `LIKE` queries on encrypted columns
- No bulk decryption during search
- Decryption only after Customer ID verification
- Security keys hashed with SHA-256 — never stored in plaintext
- Every operation is audit-logged (search, registration, authentication)
- Per-officer rate limiting prevents brute-force searches
- Audit logs auto-rotate to prevent database performance degradation
- Logs are archived, never permanently deleted

---

## License

This project is for educational and demonstration purposes.
