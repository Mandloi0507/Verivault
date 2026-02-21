"""
Duplicate Detection module for Secure KYC System.
Checks for potential duplicate identities during customer registration.
"""

from backend.similarity import compute_similarity
from backend.encryption import decrypt_field
from backend.database import get_all_customers

DUPLICATE_THRESHOLD = 85.0  # similarity % above which a duplicate is flagged


def check_duplicate(name: str) -> list:
    """
    Compare a new customer name against existing decrypted names.
    Returns a list of dicts with customer_id and similarity score for flagged duplicates.
    Only decrypts names for comparison — this is done at registration time, not search time.
    """
    if not name:
        return []

    flagged = []
    all_customers = get_all_customers()

    for customer in all_customers:
        try:
            existing_name = decrypt_field(customer["enc_name"])
        except Exception:
            continue

        score = compute_similarity(name, existing_name)
        if score >= DUPLICATE_THRESHOLD:
            flagged.append({
                "customer_id": customer["customer_id"],
                "existing_name": existing_name,
                "similarity": round(score, 2),
            })

    return flagged
