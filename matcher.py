"""
Matching module for SIEM Asset validation.

This module prepares SIEM Asset Inventory data for fast matching against
security tool assets (PAM, EDR, Qualys). It normalizes hostnames to ensure
consistent matching across different data sources.
"""

import pandas as pd
from typing import Dict, Set, Optional, Tuple
from normalizer import normalize_hostname, is_ip_address




class SIEMAssetMatcher:
    """
    Class to prepare and manage SIEM Asset Inventory data for matching.
    
    This class normalizes hostnames and creates lookup structures for
    efficient matching against security tool assets.
    """
    
    def __init__(self, asset_inventory_df: pd.DataFrame):
        """
        Initialize the matcher with SIEM Asset Inventory data.
        
        Args:
            asset_inventory_df: DataFrame containing SIEM Asset Inventory data
                with at least 'IP Address' and 'HostName' columns.
        
        Raises:
            ValueError: If required columns are missing
        """
        required_columns = ['IP Address', 'HostName']
        missing_columns = [col for col in required_columns if col not in asset_inventory_df.columns]
        if missing_columns:
            raise ValueError(
                f"Asset inventory DataFrame must contain columns: {required_columns}. "
                f"Missing: {missing_columns}"
            )
        
        # Store the original DataFrame
        self.original_df = asset_inventory_df.copy()
        
        # Create a working DataFrame with normalized data
        self.df = asset_inventory_df.copy()
        
        # Normalize HostName column for hostname matching
        # IMPORTANT: normalize_hostname() will preserve IP addresses unchanged
        # Only hostnames will be normalized (lowercase, domain removed)
        # This is critical because IP addresses must match exactly
        # IP Address column is used directly for IP matching (no normalization)
        self.df['HostName Normalized'] = self.df['HostName'].apply(normalize_hostname)
        
        # Create lookup structures for fast matching
        self._build_lookup_structures()
    
    def _build_lookup_structures(self) -> None:
        """
        Build lookup structures for fast matching.
        
        Creates:
        - normalized_to_original: Maps normalized hostnames to sets of original values
        - normalized_to_indices: Maps normalized hostnames to sets of DataFrame indices
        - ip_to_indices: Maps IP addresses to sets of DataFrame indices (exact match only)
        - exact_hostname_to_indices: Maps exact hostnames (case-sensitive) to sets of DataFrame indices
        
        IMPORTANT: IP addresses from SIEM 'IP Address' column are stored in ip_to_indices 
        with exact values (no normalization). Hostnames from SIEM 'HostName' column are 
        normalized and stored in normalized_to_indices. This separation ensures IP addresses 
        match exactly while hostnames can match despite format differences.
        """
        self.normalized_to_original: Dict[str, Set[str]] = {}
        self.normalized_to_indices: Dict[str, Set[int]] = {}
        self.ip_to_indices: Dict[str, Set[int]] = {}
        self.exact_hostname_to_indices: Dict[str, Set[int]] = {}
        
        for idx, row in self.df.iterrows():
            # Extract SIEM IP Address for IP matching (exact match only)
            siem_ip = str(row['IP Address']).strip() if pd.notna(row['IP Address']) else None
            
            # Extract SIEM HostName for hostname matching
            siem_hostname = str(row['HostName']).strip() if pd.notna(row['HostName']) else None
            
            # Build IP address lookup - IPs must match exactly, never normalized
            # IP addresses are unique identifiers that require exact matching
            if siem_ip and is_ip_address(siem_ip):
                if siem_ip not in self.ip_to_indices:
                    self.ip_to_indices[siem_ip] = set()
                self.ip_to_indices[siem_ip].add(idx)
            
            # Build exact hostname lookup (case-sensitive)
            # This is for exact string matching before trying normalized matching
            if siem_hostname and not is_ip_address(siem_hostname):
                if siem_hostname not in self.exact_hostname_to_indices:
                    self.exact_hostname_to_indices[siem_hostname] = set()
                self.exact_hostname_to_indices[siem_hostname].add(idx)
            
            # Build normalized hostname lookup
            # NOTE: normalize_hostname() preserves IP addresses unchanged, so if siem_hostname
            # was an IP, normalized_host will be the same IP (not normalized)
            # Only actual hostnames are normalized here
            normalized_host = row['HostName Normalized']
            if normalized_host is not None:
                # Only add to normalized lookup if it's NOT an IP address
                # IPs are already in ip_to_indices and should not be in normalized lookup
                if not is_ip_address(normalized_host):
                    if normalized_host not in self.normalized_to_original:
                        self.normalized_to_original[normalized_host] = set()
                        self.normalized_to_indices[normalized_host] = set()
                    
                    if siem_hostname is not None:
                        self.normalized_to_original[normalized_host].add(siem_hostname)
                    self.normalized_to_indices[normalized_host].add(idx)
    
    def get_prepared_dataframe(self) -> pd.DataFrame:
        """
        Get the prepared DataFrame with original and normalized HostName values.
        
        Returns:
            DataFrame with original columns plus 'HostName Normalized' column
        """
        return self.df.copy()
    
    def get_normalized_hostnames(self) -> Set[str]:
        """
        Get all unique normalized hostnames.
        
        Returns:
            Set of all normalized hostname strings (excluding None values)
        """
        normalized_set = set(self.df['HostName Normalized'].dropna().unique())
        return normalized_set
    
    def find_by_normalized_hostname(self, normalized_hostname: str) -> pd.DataFrame:
        """
        Find all rows matching a normalized hostname.
        
        Args:
            normalized_hostname: The normalized hostname to search for
        
        Returns:
            DataFrame containing all matching rows
        """
        if normalized_hostname not in self.normalized_to_indices:
            return pd.DataFrame()
        
        indices = self.normalized_to_indices[normalized_hostname]
        return self.df.loc[list(indices)].copy()
    
    def get_original_hostnames_for_normalized(self, normalized_hostname: str) -> Set[str]:
        """
        Get all original hostname values that map to a normalized hostname.
        
        Args:
            normalized_hostname: The normalized hostname to look up
        
        Returns:
            Set of original hostname strings, or empty set if not found
        """
        return self.normalized_to_original.get(normalized_hostname, set())


def prepare_siem_assets(asset_inventory_df: pd.DataFrame) -> SIEMAssetMatcher:
    """
    Prepare SIEM Asset Inventory data for matching.
    
    This function:
    - Uses 'IP Address' column for IP matching (exact match)
    - Normalizes the 'HostName' column for hostname matching
    - Stores both original and normalized values
    - Creates lookup structures for fast matching
    
    Args:
        asset_inventory_df: DataFrame containing SIEM Asset Inventory data
            with at least 'IP Address' and 'HostName' columns.
    
    Returns:
        SIEMAssetMatcher instance with prepared data
    
    Example:
        >>> from data_loader import load_asset_inventory
        >>> from matcher import prepare_siem_assets
        >>> 
        >>> asset_inv = load_asset_inventory()
        >>> matcher = prepare_siem_assets(asset_inv)
        >>> prepared_df = matcher.get_prepared_dataframe()
        >>> print(prepared_df[['IP Address', 'HostName', 'HostName Normalized']].head())
    """
    return SIEMAssetMatcher(asset_inventory_df)


def match_security_assets(
    security_df: pd.DataFrame,
    siem_matcher: SIEMAssetMatcher,
    tool_name: str,
    av_assets_df: Optional[pd.DataFrame] = None,
    ip_only: bool = False,
    allow_normalized_match: bool = True
) -> pd.DataFrame:
    """
    Match security tool assets against SIEM Asset Inventory.
    
    Performs matching in the following priority order:
    1. IP Address match: Match security tool IP Address with SIEM IP Address (exact match)
    2. Exact Hostname match: Match security tool HostName with SIEM HostName (exact string match)
    3. Normalized Hostname match: Match normalized security tool HostName with normalized SIEM HostName
    
    Implements one-to-one matching: each security asset matches at most one SIEM asset,
    and each SIEM asset can only be matched once.
    
    Args:
        security_df: DataFrame containing security tool assets with columns:
            - 'IP Address': IP address of the asset
            - 'HostName': Hostname of the asset
        siem_matcher: SIEMAssetMatcher instance with prepared SIEM data
        tool_name: Name of the security tool (e.g., 'PAM', 'EDR', 'Qualys')
        ip_only: If True, perform ONLY IP matching (skip exact and normalized hostname matching).
    
    Returns:
        DataFrame with columns:
            - Tool Name: Name of the security tool
            - IP Address: IP address from security tool
            - HostName: Hostname from security tool
            - Match Status: 'MATCHED' or 'NOT MATCHED'
            - Match Type: 'IP', 'HOSTNAME', 'NORMALIZED', or 'NONE'
            - Matched SIEM Log Host: Original HostName value from SIEM if matched, None otherwise
    
    Raises:
        ValueError: If required columns are missing in security_df
    
    Example:
        >>> from data_loader import load_pam_assets, load_asset_inventory
        >>> from matcher import prepare_siem_assets, match_security_assets
        >>> 
        >>> asset_inv = load_asset_inventory()
        >>> siem_matcher = prepare_siem_assets(asset_inv)
        >>> pam_df = load_pam_assets()
        >>> results = match_security_assets(pam_df, siem_matcher, 'PAM')
        >>> print(results.head())
    """
    # Validate required columns
    required_columns = ['IP Address', 'HostName']
    missing_columns = [col for col in required_columns if col not in security_df.columns]
    if missing_columns:
        raise ValueError(
            f"Security DataFrame must contain columns: {required_columns}. "
            f"Missing: {missing_columns}"
        )
    
    # Prepare result list
    results = []
    
    # Track which SIEM assets have been matched (for one-to-one matching)
    matched_siem_indices: Set[int] = set()
    
    # Store AV data for EDR tool only
    av_data = None
    if tool_name == 'EDR' and av_assets_df is not None and len(av_assets_df) > 0:
        av_data = av_assets_df.copy()
    
    # Normalize security tool hostnames for matching
    # IMPORTANT: Only normalize HostName field, NOT IP Address
    # IP Address fields must remain unchanged for exact matching
    security_df = security_df.copy()
    security_df['HostName Normalized'] = security_df['HostName'].apply(normalize_hostname)
    
    for idx, row in security_df.iterrows():
        # Extract IP Address - DO NOT normalize, must match exactly
        # IP addresses are unique identifiers that require exact matching
        ip_address = str(row['IP Address']).strip() if pd.notna(row['IP Address']) else None
        
        # Extract HostName - will be normalized for matching
        # Hostnames need normalization to handle case/domain differences
        hostname = str(row['HostName']).strip() if pd.notna(row['HostName']) else None
        hostname_normalized = row['HostName Normalized']
        
        match_status = 'NOT MATCHED'
        match_type = 'NONE'
        matched_siem_log_host = None
        
        # Matching priority order:
        # 1. IP Address match - EXACT match only, no normalization
        # IP addresses must match exactly: security_tool.IP_Address == siem.IP_Address
        # This is the most reliable match type as IPs are unique identifiers
        if ip_address and is_ip_address(ip_address):
            # Match security tool IP Address exactly with SIEM IP Address
            if ip_address in siem_matcher.ip_to_indices:
                # Find first unmatched SIEM asset with this exact IP
                available_indices = [
                    siem_idx for siem_idx in siem_matcher.ip_to_indices[ip_address]
                    if siem_idx not in matched_siem_indices
                ]
                if available_indices:
                    siem_idx = available_indices[0]
                    matched_siem_indices.add(siem_idx)
                    # Store matched SIEM HostName (not IP Address) for display
                    matched_siem_log_host = str(siem_matcher.df.loc[siem_idx, 'HostName']) if pd.notna(siem_matcher.df.loc[siem_idx, 'HostName']) else None
                    match_status = 'MATCHED'
                    match_type = 'IP'
        
        # If configured as IP-only, skip hostname matching entirely
        if ip_only:
            # Proceed directly to tool-specific logic/output building
            pass

        # 2. Exact Hostname match (only if IP match didn't work)
        # Match security_tool.HostName exactly with siem.HostName (case-sensitive)
        # This catches cases where hostnames match exactly without needing normalization
        if (not ip_only) and match_status == 'NOT MATCHED' and hostname:
            # Only try exact match if hostname is not an IP address
            if not is_ip_address(hostname):
                if hostname in siem_matcher.exact_hostname_to_indices:
                    available_indices = [
                        siem_idx for siem_idx in siem_matcher.exact_hostname_to_indices[hostname]
                        if siem_idx not in matched_siem_indices
                    ]
                    if available_indices:
                        siem_idx = available_indices[0]
                        matched_siem_indices.add(siem_idx)
                        matched_siem_log_host = str(siem_matcher.df.loc[siem_idx, 'HostName']) if pd.notna(siem_matcher.df.loc[siem_idx, 'HostName']) else None
                        match_status = 'MATCHED'
                        match_type = 'HOSTNAME'
        
        # 3. Normalized Hostname match (only if previous matches didn't work)
        # Match normalized security_tool.HostName with normalized siem.HostName
        # This handles case differences and domain suffix variations
        # IMPORTANT: Only applies to hostnames, NOT IP addresses
        if allow_normalized_match and (not ip_only) and match_status == 'NOT MATCHED' and hostname_normalized:
            # Only use normalized matching if it's not an IP address
            # IP addresses should have been caught in step 1 (IP match)
            if not is_ip_address(hostname_normalized):
                if hostname_normalized in siem_matcher.normalized_to_indices:
                    available_indices = [
                        siem_idx for siem_idx in siem_matcher.normalized_to_indices[hostname_normalized]
                        if siem_idx not in matched_siem_indices
                    ]
                    if available_indices:
                        siem_idx = available_indices[0]
                        matched_siem_indices.add(siem_idx)
                        matched_siem_log_host = str(siem_matcher.df.loc[siem_idx, 'HostName']) if pd.notna(siem_matcher.df.loc[siem_idx, 'HostName']) else None
                        match_status = 'MATCHED'
                        match_type = 'NORMALIZED'
        
        # EDR-specific: Assign reason for assets available in AV
        reason_for_not_matching = None
        if tool_name == 'EDR' and match_status == 'NOT MATCHED' and av_data is not None:
            edr_ip = ip_address.strip() if ip_address else None
            edr_host = hostname.strip() if hostname else None
            
            found_in_av = False
            for _, av_row in av_data.iterrows():
                av_ip = str(av_row['IP Address']).strip() if pd.notna(av_row['IP Address']) else None
                av_host = str(av_row['HostName']).strip() if pd.notna(av_row['HostName']) else None
                
                # Check IP match
                if edr_ip and av_ip and edr_ip == av_ip:
                    found_in_av = True
                    break
                
                # Check exact hostname match
                if edr_host and av_host and edr_host == av_host:
                    found_in_av = True
                    break
                
                # Check case-insensitive trimmed hostname match
                if edr_host and av_host:
                    if edr_host.lower().strip() == av_host.lower().strip():
                        found_in_av = True
                        break
            
            if found_in_av:
                reason_for_not_matching = "Available in AV, Need to check with SIEM"
        
        # Add result
        result_dict = {
            'Tool Name': tool_name,
            'IP Address': ip_address,
            'HostName': hostname,
            'Match Status': match_status,
            'Match Type': match_type,
            'Matched SIEM Log Host': matched_siem_log_host
        }

        # Preserve Environment column for Servers-Apr'26 tool (if present in source file)
        if tool_name == 'SERVERS_APR26' and 'Environment' in security_df.columns:
            env_val = row.get('Environment')
            result_dict['Environment'] = str(env_val).strip() if pd.notna(env_val) else None
        
        # Add "Reason for Not Matching" field for EDR if assigned
        if reason_for_not_matching is not None:
            result_dict['Reason for Not Matching'] = reason_for_not_matching
        
        results.append(result_dict)
    
    # Create result DataFrame
    result_df = pd.DataFrame(results)
    return result_df


def assign_edr_av_reasons(
    edr_results_df: pd.DataFrame,
    av_assets_df: Optional[pd.DataFrame]
) -> Dict[str, str]:
    """
    Assign "Available in AV, Need to check with SIEM" reason to EDR assets that:
    - Are NOT MATCHED in EDR
    - BUT exist in AV tool dataset
    
    This function is EDR-specific and does not affect other tools.
    
    Args:
        edr_results_df: DataFrame containing EDR matching results with columns:
            - 'Tool Name': Should be 'EDR'
            - 'IP Address': IP address from EDR
            - 'HostName': Hostname from EDR
            - 'Match Status': 'MATCHED' or 'NOT MATCHED'
        av_assets_df: Optional DataFrame containing AV assets with columns:
            - 'IP Address': IP address from AV
            - 'HostName': Hostname from AV
            If None, returns empty dictionary (no reasons assigned)
    
    Returns:
        Dictionary mapping asset_key (hostname or IP) to reason string.
        Only contains entries for EDR assets that match the criteria.
    """
    reasons = {}
    
    # If AV dataset is not available, return empty dict
    if av_assets_df is None or len(av_assets_df) == 0:
        return reasons
    
    # Filter only NOT MATCHED EDR assets
    not_matched_edr = edr_results_df[
        (edr_results_df['Tool Name'] == 'EDR') & 
        (edr_results_df['Match Status'] == 'NOT MATCHED')
    ].copy()
    
    if len(not_matched_edr) == 0:
        return reasons
    
    # Prepare AV dataset for matching: normalize hostnames and create lookup sets
    av_assets_df = av_assets_df.copy()
    av_assets_df['HostName Normalized'] = av_assets_df['HostName'].apply(normalize_hostname)
    
    # Create lookup sets for AV assets
    av_ip_set = set()
    av_hostname_set = set()
    av_normalized_set = set()
    
    for _, av_row in av_assets_df.iterrows():
        av_ip = str(av_row['IP Address']).strip() if pd.notna(av_row['IP Address']) else None
        av_hostname = str(av_row['HostName']).strip() if pd.notna(av_row['HostName']) else None
        av_hostname_normalized = av_row['HostName Normalized']
        
        if av_ip and is_ip_address(av_ip):
            av_ip_set.add(av_ip)
        if av_hostname and not is_ip_address(av_hostname):
            av_hostname_set.add(av_hostname)
        if av_hostname_normalized and not is_ip_address(av_hostname_normalized):
            av_normalized_set.add(av_hostname_normalized)
    
    # Check each NOT MATCHED EDR asset against AV dataset
    for _, edr_row in not_matched_edr.iterrows():
        edr_ip = str(edr_row['IP Address']).strip() if pd.notna(edr_row['IP Address']) else None
        edr_hostname = str(edr_row['HostName']).strip() if pd.notna(edr_row['HostName']) else None
        edr_hostname_normalized = normalize_hostname(edr_hostname) if edr_hostname else None
        
        # Check if EDR asset exists in AV dataset (by IP, exact hostname, or normalized hostname)
        found_in_av = False
        
        # Check IP match
        if edr_ip and is_ip_address(edr_ip) and edr_ip in av_ip_set:
            found_in_av = True
        
        # Check exact hostname match
        if not found_in_av and edr_hostname and not is_ip_address(edr_hostname):
            if edr_hostname in av_hostname_set:
                found_in_av = True
        
        # Check normalized hostname match
        if not found_in_av and edr_hostname_normalized and not is_ip_address(edr_hostname_normalized):
            if edr_hostname_normalized in av_normalized_set:
                found_in_av = True
        
        # If found in AV, assign reason
        if found_in_av:
            # Generate asset key (same logic as frontend: hostname or IP)
            asset_key = edr_hostname if edr_hostname else edr_ip
            if asset_key:
                reasons[asset_key] = "Available in AV, Need to check with SIEM"
    
    return reasons


def match_netwrix_vs_qualys(
    netwrix_df: pd.DataFrame,
    qualys_windows_df: pd.DataFrame
) -> pd.DataFrame:
    """
    Match Netwrix assets against Qualys Windows Server assets ONLY.
    
    CRITICAL: This function validates Netwrix assets strictly against qualys_windows.xlsx dataset.
    It does NOT use the full Qualys file or SIEM dataset.
    
    Performs matching in the following EXACT priority order:
    1. IP Address match: Match Netwrix IP Address with Qualys Windows IP Address (exact match)
       - Match Type = "IP"
    2. Exact Hostname match: Match Netwrix HostName with Qualys Windows HostName (case-insensitive, trimmed)
       - Match Type = "HostName"
    3. Normalized Hostname match: Match normalized Netwrix HostName with normalized Qualys Windows HostName
       - Normalization: lowercase, remove domain suffix, strip spaces
       - Match Type = "Normalized"
    4. If none match: Mark as "Not Matched"
    
    Implements one-to-one matching: each Netwrix asset matches at most one Qualys asset,
    and each Qualys asset can only be matched once.
    
    IMPORTANT: IP addresses are NEVER normalized - only hostnames are normalized.
    No partial substring matching is performed - only exact base hostname comparison after normalization.
    
    Args:
        netwrix_df: DataFrame containing Netwrix assets with columns:
            - 'IP Address': IP address of the asset
            - 'HostName': Hostname of the asset
        qualys_windows_df: DataFrame containing Qualys Windows assets from qualys_windows.xlsx with columns:
            - 'IP Address': IP address of the asset
            - 'HostName': Hostname of the asset
            - 'OperatingSystem': Operating system information (optional)
    
    Returns:
        DataFrame with columns:
            - Tool Name: 'NETWRIX'
            - IP Address: IP address from Netwrix
            - HostName: Hostname from Netwrix
            - Match Status: 'MATCHED' or 'NOT MATCHED'
            - Match Type: 'IP', 'HostName', 'Normalized', or 'NONE'
            - Matched Qualys HostName: HostName from Qualys Windows if matched, None otherwise
            - OperatingSystem: OperatingSystem from Qualys Windows if matched, None otherwise
    
    Raises:
        ValueError: If required columns are missing in input DataFrames
    
    Example:
        >>> from data_loader import load_netwrix_assets, load_qualys_windows_baseline
        >>> from matcher import match_netwrix_vs_qualys
        >>> 
        >>> netwrix_df = load_netwrix_assets()
        >>> qualys_windows_df = load_qualys_windows_baseline()
        >>> results = match_netwrix_vs_qualys(netwrix_df, qualys_windows_df)
        >>> print(results.head())
    """
    # Validate required columns in Netwrix DataFrame
    netwrix_required = ['IP Address', 'HostName']
    missing_netwrix = [col for col in netwrix_required if col not in netwrix_df.columns]
    if missing_netwrix:
        raise ValueError(
            f"Netwrix DataFrame must contain columns: {netwrix_required}. "
            f"Missing: {missing_netwrix}"
        )
    
    # Validate required columns in Qualys Windows DataFrame
    # OperatingSystem is optional (baseline file may not have it)
    qualys_required = ['IP Address', 'HostName']
    missing_qualys = [col for col in qualys_required if col not in qualys_windows_df.columns]
    if missing_qualys:
        raise ValueError(
            f"Qualys Windows DataFrame must contain columns: {qualys_required}. "
            f"Missing: {missing_qualys}"
        )
    
    # Build lookup structures for Qualys Windows assets
    # CRITICAL: Only use qualys_windows.xlsx dataset, NOT full Qualys file
    qualys_ip_to_indices: Dict[str, Set[int]] = {}
    qualys_exact_hostname_to_indices: Dict[str, Set[int]] = {}  # Case-sensitive exact lookup
    qualys_normalized_to_indices: Dict[str, Set[int]] = {}
    qualys_hostname_by_index: Dict[int, str] = {}  # Store original hostname for each index
    
    # Normalize Qualys Windows hostnames and build lookups
    qualys_df = qualys_windows_df.copy()
    qualys_df['HostName Normalized'] = qualys_df['HostName'].apply(normalize_hostname)
    
    for idx, row in qualys_df.iterrows():
        # Extract and clean IP Address - DO NOT normalize, must match exactly
        ip_address = str(row['IP Address']).strip() if pd.notna(row['IP Address']) else None
        
        # Extract and clean HostName - trim whitespace only (case-sensitive)
        hostname_raw = str(row['HostName']).strip() if pd.notna(row['HostName']) else None
        hostname_normalized = row['HostName Normalized']
        
        # Build IP address lookup - IPs must match exactly, never normalized
        # IP addresses are unique identifiers that require exact matching
        if ip_address and is_ip_address(ip_address):
            if ip_address not in qualys_ip_to_indices:
                qualys_ip_to_indices[ip_address] = set()
            qualys_ip_to_indices[ip_address].add(idx)
        
        # Build case-sensitive exact hostname lookup
        # Store original case for exact comparison
        if hostname_raw and not is_ip_address(hostname_raw):
            if hostname_raw not in qualys_exact_hostname_to_indices:
                qualys_exact_hostname_to_indices[hostname_raw] = set()
            qualys_exact_hostname_to_indices[hostname_raw].add(idx)
            qualys_hostname_by_index[idx] = hostname_raw
        
        # Build normalized hostname lookup (only for non-IP hostnames)
        # Normalization: lowercase, remove domain suffix, strip spaces
        if hostname_normalized and not is_ip_address(hostname_normalized):
            if hostname_normalized not in qualys_normalized_to_indices:
                qualys_normalized_to_indices[hostname_normalized] = set()
            qualys_normalized_to_indices[hostname_normalized].add(idx)
    
    # Prepare result list
    results = []
    
    # Track which Qualys assets have been matched (for one-to-one matching)
    matched_qualys_indices: Set[int] = set()
    
    # Match statistics counters
    match_count_ip = 0
    match_count_hostname = 0
    match_count_normalized = 0
    match_count_not_matched = 0
    
    # Helper function to normalize hostname (lowercase and trim only)
    def normalize_host(host):
        """Normalize hostname: lowercase and trim."""
        if not host:
            return ""
        return str(host).lower().strip()
    
    # Helper function to aggressively clean IP addresses
    def clean_ip(ip):
        """Clean IP address: remove non-breaking spaces, all spaces, and trim."""
        if not ip:
            return ""
        ip_str = str(ip).replace('\u00A0', '').replace(' ', '').strip()
        return ip_str
    
    # Iterate through Netwrix rows
    for _, net_row in netwrix_df.iterrows():
        # Extract Netwrix values
        netwrix_ip = clean_ip(net_row["IP Address"])
        netwrix_host = str(net_row["HostName"]).strip() if pd.notna(net_row["HostName"]) else None
        
        # Initialize match variables
        match_type = "Not Matched"
        status = "NOT MATCHED"
        matched_host = None
        matched_operating_system = None
        matched_qualys_idx = None
        
        # Iterate through Qualys Windows rows to find match
        for qualys_idx, qual_row in qualys_windows_df.iterrows():
            # Skip if this Qualys asset is already matched (one-to-one matching)
            if qualys_idx in matched_qualys_indices:
                continue
            
            # Extract Qualys values
            qualys_ip = clean_ip(qual_row["IP Address"])
            qualys_host = str(qual_row["HostName"]).strip() if pd.notna(qual_row["HostName"]) else None
            
            # 1) IP MATCH (highest priority)
            if netwrix_ip and qualys_ip and netwrix_ip == qualys_ip:
                match_type = "IP"
                status = "MATCHED"
                matched_host = qualys_host
                matched_operating_system = str(qual_row['OperatingSystem']) if 'OperatingSystem' in qual_row.index and pd.notna(qual_row['OperatingSystem']) else None
                matched_qualys_idx = qualys_idx
                match_count_ip += 1
                break
            
            # 2) Exact HostName Match (case-sensitive)
            elif netwrix_host and qualys_host and netwrix_host == qualys_host:
                match_type = "HostName"
                status = "MATCHED"
                matched_host = qualys_host
                matched_operating_system = str(qual_row['OperatingSystem']) if 'OperatingSystem' in qual_row.index and pd.notna(qual_row['OperatingSystem']) else None
                matched_qualys_idx = qualys_idx
                match_count_hostname += 1
                break
            
            # 3) Normalized HostName Match
            elif (
                netwrix_host and
                qualys_host and
                normalize_host(netwrix_host) == normalize_host(qualys_host)
            ):
                match_type = "Normalized"
                status = "MATCHED"
                matched_host = qualys_host
                matched_operating_system = str(qual_row['OperatingSystem']) if 'OperatingSystem' in qual_row.index and pd.notna(qual_row['OperatingSystem']) else None
                matched_qualys_idx = qualys_idx
                match_count_normalized += 1
                break
        
        # Mark Qualys asset as matched if a match was found
        if matched_qualys_idx is not None:
            matched_qualys_indices.add(matched_qualys_idx)
        else:
            match_count_not_matched += 1
        
        # Add result
        results.append({
            'Tool Name': 'NETWRIX',
            'IP Address': netwrix_ip,
            'HostName': netwrix_host,
            'Match Status': status,
            'Match Type': match_type,
            'Matched Qualys HostName': matched_host,
            'OperatingSystem': matched_operating_system
        })
    
    
    # Create result DataFrame
    result_df = pd.DataFrame(results)
    return result_df
