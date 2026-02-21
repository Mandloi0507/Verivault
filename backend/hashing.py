"""
Hashing module for Secure KYC System.
Provides deterministic HMAC-SHA256 hashing for search tokens.
"""

import hmac
import hashlib
from backend.config import HMAC_SECRET_KEY


def hmac_hash(token: str) -> str:
    """
    Compute HMAC-SHA256 hash of a lowercase token.
    Deterministic: same token always produces the same hash.
    """
    return hmac.new(
        HMAC_SECRET_KEY.encode("utf-8"),
        token.lower().strip().encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
