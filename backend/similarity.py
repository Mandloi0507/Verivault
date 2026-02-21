"""
Similarity module for Secure KYC System.
Provides fuzzy string similarity scoring using RapidFuzz.
"""

from rapidfuzz import fuzz


def compute_similarity(str1: str, str2: str) -> float:
    """
    Compute fuzzy similarity ratio between two strings.
    Returns a float between 0 and 100.
    """
    if not str1 or not str2:
        return 0.0
    return fuzz.ratio(str1.lower().strip(), str2.lower().strip())
