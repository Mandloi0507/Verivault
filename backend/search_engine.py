"""
Search Engine module for Secure KYC System.
Core orchestrator for privacy-preserving customer search and registration.
"""

from backend.token_utils import tokenize_name, hash_tokens
from backend.encryption import encrypt_field, decrypt_field
from backend.validation import validate_name, validate_phone, validate_pan, validate_address
from backend.database import (
    init_db, get_next_customer_id, insert_customer,
    search_by_token_hashes, get_customer_by_record_id,
    get_customer_by_customer_id
)
from backend.duplicate_detection import check_duplicate
from backend.rate_limiter import check_rate_limit, record_attempt
from backend.audit_logger import log_action


# --- Data Masking Helpers ---

def mask_phone(phone: str) -> str:
    """
    Mask phone: show first 2 and last 2 digits.
    Example: 9876543210 → 98******10
    """
    if not phone or len(phone) < 4:
        return "****"
    return phone[:2] + "*" * (len(phone) - 4) + phone[-2:]


def mask_pan(pan: str) -> str:
    """
    Mask PAN: show first 2 and last 2 characters.
    Example: ABCDE1234F → AB******4F
    """
    if not pan or len(pan) < 4:
        return "****"
    return pan[:2] + "*" * (len(pan) - 4) + pan[-2:]


def mask_address(address: str) -> str:
    """
    Mask address: show first 4 characters, rest replaced with *.
    """
    if not address:
        return "****"
    if len(address) <= 4:
        return address
    return address[:4] + "*" * (len(address) - 4)


# --- Registration ---

def register_customer(name: str, phone: str, pan: str, address: str, officer_id: str = "SYSTEM") -> dict:
    """
    Register a new customer with encrypted storage and token indexing.
    Returns a dict with status, customer_id, and any duplicate warnings.
    """
    # Validate inputs
    errors = []
    if not validate_name(name):
        errors.append("Invalid name. Must contain only letters and spaces.")
    if not validate_phone(phone):
        errors.append("Invalid phone. Must be exactly 10 digits.")
    if not validate_pan(pan):
        errors.append("Invalid PAN. Must match format: ABCDE1234F")
    if not validate_address(address):
        errors.append("Address cannot be empty.")

    if errors:
        log_action(officer_id, "REGISTRATION", f"name={name}", "FAILURE")
        return {"status": "error", "errors": errors}

    # Check for duplicates
    duplicates = check_duplicate(name)

    # Generate customer ID
    customer_id = get_next_customer_id()

    # Encrypt sensitive fields
    enc_name = encrypt_field(name)
    enc_phone = encrypt_field(phone)
    enc_pan = encrypt_field(pan)
    enc_address = encrypt_field(address)

    # Tokenize and hash the name
    tokens = tokenize_name(name)
    token_hashes = hash_tokens(tokens)

    # Store in database
    record_id = insert_customer(customer_id, enc_name, enc_phone, enc_pan, enc_address, token_hashes)

    log_action(officer_id, "REGISTRATION", f"name={name}", "SUCCESS")

    result = {
        "status": "success",
        "customer_id": customer_id,
        "record_id": record_id,
        "message": f"Customer registered successfully with ID: {customer_id}",
    }

    if duplicates:
        result["duplicate_warnings"] = duplicates

    return result


# --- Secure Search ---

def secure_search(name: str, customer_id: str = "", officer_id: str = "OFFICER001") -> dict:
    """
    Privacy-preserving search:
    1. Rate-limit check
    2. Tokenize name → hash tokens → query token_index
    3. If customer_id provided: exact match verification before decryption
    4. Decrypt only the verified record; apply masking
    5. Audit log the attempt

    Returns dict with status and results.
    """
    if not name or not name.strip():
        return {"status": "error", "message": "Name is required for search."}

    # Rate limit check
    if not check_rate_limit(officer_id):
        log_action(officer_id, "SEARCH", f"name={name}", "RATE_LIMITED")
        return {"status": "error", "message": "Rate limit exceeded. Please try again later."}

    # Record the attempt
    record_attempt(officer_id)

    # Step 1 & 2: Tokenize and hash
    tokens = tokenize_name(name)
    if not tokens:
        log_action(officer_id, "SEARCH", f"name={name}", "FAILURE")
        return {"status": "error", "message": "Invalid search name."}

    token_hashes = hash_tokens(tokens)

    # Step 3: Match hashes in token_index → get candidate record IDs
    candidate_ids = search_by_token_hashes(token_hashes)

    if not candidate_ids:
        log_action(officer_id, "SEARCH", f"name={name}, cid={customer_id}", "NO_MATCH")
        return {"status": "no_match", "message": "No matching records found.", "results": []}

    # Step 4 & 5: If customer_id provided → exact match before decryption
    if customer_id and customer_id.strip():
        customer_id = customer_id.strip().upper()
        # Find the candidate whose customer_id matches
        verified_record = None
        for rid in candidate_ids:
            row = get_customer_by_record_id(rid)
            if row and row["customer_id"] == customer_id:
                verified_record = row
                break

        if not verified_record:
            log_action(officer_id, "SEARCH", f"name={name}, cid={customer_id}", "CID_MISMATCH")
            return {
                "status": "no_match",
                "message": f"No record found matching name '{name}' with Customer ID '{customer_id}'.",
                "results": [],
            }

        # Decrypt only this single verified record
        decrypted = {
            "customer_id": verified_record["customer_id"],
            "name": decrypt_field(verified_record["enc_name"]),
            "phone": mask_phone(decrypt_field(verified_record["enc_phone"])),
            "pan": mask_pan(decrypt_field(verified_record["enc_pan"])),
            "address": mask_address(decrypt_field(verified_record["enc_address"])),
            "match_type": "EXACT",
        }

        log_action(officer_id, "SEARCH", f"name={name}, cid={customer_id}", "SUCCESS")
        return {"status": "success", "results": [decrypted], "message": "Verified record found."}

    else:
        # Partial name search — return masked candidates WITHOUT full decryption
        masked_results = []
        for rid in candidate_ids:
            row = get_customer_by_record_id(rid)
            if not row:
                continue
            # Decrypt only the name for display; mask everything else
            decrypted_name = decrypt_field(row["enc_name"])
            masked_results.append({
                "customer_id": row["customer_id"],
                "name": decrypted_name,
                "phone": mask_phone(decrypt_field(row["enc_phone"])),
                "pan": mask_pan(decrypt_field(row["enc_pan"])),
                "address": mask_address(decrypt_field(row["enc_address"])),
                "match_type": "PARTIAL",
            })

        log_action(officer_id, "SEARCH", f"name={name}", "SUCCESS_PARTIAL")
        return {
            "status": "success",
            "results": masked_results,
            "message": f"Found {len(masked_results)} candidate(s). Provide Customer ID for exact verification.",
        }
