"""
Configuration module for Secure KYC System.
Loads environment variables and provides system-wide settings.
"""

import os
from dotenv import load_dotenv
from cryptography.fernet import Fernet

# Load .env from project root
_env_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
load_dotenv(_env_path)

# ---------- Encryption Key ----------
_raw_key = os.getenv("ENCRYPTION_KEY", "")
if not _raw_key or _raw_key == "your-fernet-key-will-be-auto-generated":
    # Auto-generate a valid Fernet key and persist it
    _generated = Fernet.generate_key().decode()
    ENCRYPTION_KEY = _generated
    # Write back so future runs use the same key
    lines = []
    if os.path.exists(_env_path):
        with open(_env_path, "r") as f:
            lines = f.readlines()
    new_lines = []
    found = False
    for line in lines:
        if line.startswith("ENCRYPTION_KEY="):
            new_lines.append(f"ENCRYPTION_KEY={_generated}\n")
            found = True
        else:
            new_lines.append(line)
    if not found:
        new_lines.append(f"ENCRYPTION_KEY={_generated}\n")
    with open(_env_path, "w") as f:
        f.writelines(new_lines)
else:
    ENCRYPTION_KEY = _raw_key

# ---------- HMAC Secret ----------
HMAC_SECRET_KEY = os.getenv("HMAC_SECRET_KEY", "default_hmac_secret_key")

# ---------- Rate Limiting ----------
RATE_LIMIT_MAX = int(os.getenv("RATE_LIMIT_MAX", "10"))
RATE_LIMIT_WINDOW_SECONDS = int(os.getenv("RATE_LIMIT_WINDOW_SECONDS", "60"))

# ---------- Database ----------
DB_PATH = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "customers.db")
