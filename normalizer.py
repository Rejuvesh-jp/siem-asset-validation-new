"""
Hostname normalization module for SIEM Asset validation.

This module provides functions to normalize hostnames from different data sources
to ensure consistent matching and comparison. Different systems may store hostnames
in various formats (with/without domain suffixes, different cases, etc.), so
normalization is essential for accurate asset matching and validation.

IMPORTANT: IP addresses must NEVER be normalized. IP addresses are unique identifiers
that must be matched exactly. Normalizing IP addresses (e.g., "10.10.10.106" -> "10")
would break IP-based matching and cause incorrect asset correlations.
"""

import re
from typing import Optional, Union


def is_ip_address(value: Optional[Union[str, float]]) -> bool:
    """
    Check if a value is a valid IPv4 address.
    
    IP addresses must be identified and excluded from hostname normalization
    because they are unique identifiers that require exact matching. Normalizing
    IP addresses would corrupt the address format and break IP-based matching.
    
    Args:
        value: The value to check. Can be a string, None, or a float
               (which pandas may use for NaN values).
    
    Returns:
        True if the value is a valid IPv4 address, False otherwise.
    
    Examples:
        >>> is_ip_address("10.10.10.106")
        True
        
        >>> is_ip_address("192.168.1.1")
        True
        
        >>> is_ip_address("server01.example.com")
        False
        
        >>> is_ip_address("10.10.10.256")
        False
        
        >>> is_ip_address(None)
        False
    """
    if value is None:
        return False
    
    # Handle pandas NaN values
    if isinstance(value, float):
        try:
            if value != value:  # NaN comparison: NaN != NaN is True
                return False
        except (TypeError, ValueError):
            return False
    
    str_value = str(value).strip()
    
    # IPv4 pattern: 4 groups of 1-3 digits separated by dots
    ip_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    
    if re.match(ip_pattern, str_value):
        # Validate that each octet is between 0-255
        try:
            parts = str_value.split('.')
            return all(0 <= int(part) <= 255 for part in parts)
        except ValueError:
            return False
    
    return False


def normalize_hostname(value: Optional[Union[str, float]]) -> Optional[str]:
    """
    Normalize a hostname value for consistent comparison.
    
    CRITICAL: This function ONLY normalizes hostnames. IP addresses are returned
    unchanged to preserve exact matching. IP addresses are unique identifiers that
    must never be normalized (e.g., "10.10.10.106" must remain "10.10.10.106",
    not "10").
    
    Hostname normalization is required for SIEM correlation because:
    - Different systems store hostnames with varying domain suffixes
      (e.g., "server01.example.com" vs "server01" vs "SERVER01.example.com")
    - Case differences can prevent matches (e.g., "SERVER01" vs "server01")
    - Domain information may be inconsistent across data sources
    - SIEM systems need to correlate assets despite these format differences
    
    This function standardizes hostnames by:
    1. Checking if value is an IP address → return unchanged (IPs must match exactly)
    2. Converting to lowercase for case-insensitive matching
    3. Removing domain suffix (everything after the first ".") to focus on
       the base hostname, as domain information may vary across systems
    4. Handling null/empty values safely by returning None
    
    Args:
        value: The hostname value to normalize. Can be a string, None, or
               a float (which pandas may use for NaN values).
    
    Returns:
        - If value is an IP address: returns the IP address unchanged
        - If value is a hostname: returns normalized hostname (lowercase, without domain suffix)
        - If value is null/empty: returns None
    
    Examples:
        >>> normalize_hostname("SERVER01.example.com")
        'server01'
        
        >>> normalize_hostname("host-02.subdomain.domain.com")
        'host-02'
        
        >>> normalize_hostname("SimpleHost")
        'simplehost'
        
        >>> normalize_hostname("10.10.10.106")
        '10.10.10.106'  # IP address returned unchanged
        
        >>> normalize_hostname(None)
        None
        
        >>> normalize_hostname("")
        None
        
        >>> normalize_hostname(float('nan'))
        None
    """
    # Handle None values
    if value is None:
        return None
    
    # Handle pandas NaN values (which are represented as float('nan'))
    if isinstance(value, float):
        # Check if it's NaN
        try:
            if value != value:  # NaN comparison: NaN != NaN is True
                return None
        except (TypeError, ValueError):
            return None
    
    # Convert to string and strip whitespace
    str_value = str(value).strip()
    
    # Handle empty strings after conversion
    if not str_value:
        return None
    
    # CRITICAL: Check if value is an IP address
    # IP addresses must NOT be normalized - they are unique identifiers that require exact matching
    # Normalizing IPs (e.g., "10.10.10.106" -> "10") would break IP-based matching
    if is_ip_address(str_value):
        return str_value  # Return IP address unchanged
    
    # Normalize hostname: convert to lowercase
    normalized = str_value.lower()
    
    # Remove domain suffix (everything after the first ".")
    # Split on "." and take only the first part
    # This allows matching "server01.example.com" with "server01"
    if "." in normalized:
        normalized = normalized.split(".", 1)[0]
    
    return normalized
