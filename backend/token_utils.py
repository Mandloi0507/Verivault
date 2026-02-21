"""
Token utilities for Secure KYC System.
Handles name tokenization and token hashing for searchable encryption.
"""

import re
from backend.hashing import hmac_hash


def tokenize_name(name: str) -> list:
    """
    Split a name into lowercase tokens.
    Example: "Priyanka Mandloi" → ["priyanka", "mandloi"]
    """
    if not name:
        return []
    # Remove special characters, split on whitespace
    cleaned = re.sub(r"[^a-zA-Z\s]", "", name)
    tokens = [t.lower().strip() for t in cleaned.split() if t.strip()]
    return tokens


def hash_tokens(tokens: list) -> list:
    """
    Hash each token using HMAC-SHA256.
    Returns a list of hex digests.
    """
    return [hmac_hash(token) for token in tokens]
