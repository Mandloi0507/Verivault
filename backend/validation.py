"""
Validation module for Secure KYC System.
Input validation for customer registration fields.
"""

import re


def validate_pan(pan: str) -> bool:
    """
    Validate PAN number.
    Strict format: ABCDE1234F (5 uppercase letters, 4 digits, 1 uppercase letter)
    """
    if not pan:
        return False
    return bool(re.match(r"^[A-Z]{5}[0-9]{4}[A-Z]$", pan.strip()))


def validate_phone(phone: str) -> bool:
    """
    Validate phone number.
    Must be exactly 10 digits.
    """
    if not phone:
        return False
    return bool(re.match(r"^\d{10}$", phone.strip()))


def validate_name(name: str) -> bool:
    """
    Validate customer name.
    Must be non-empty, contain only alphabetic characters and spaces.
    """
    if not name or not name.strip():
        return False
    return bool(re.match(r"^[a-zA-Z\s]+$", name.strip()))


def validate_address(address: str) -> bool:
    """
    Validate address.
    Must be non-empty.
    """
    return bool(address and address.strip())
