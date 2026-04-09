"""
Data loader module for SIEM Asset validation.

This module loads Excel files from the data/ folder and returns them as pandas DataFrames
with basic validation to ensure required columns exist.
"""

import pandas as pd
import os
from pathlib import Path
from typing import Tuple, Optional


# Define the data directory path
DATA_DIR = Path(__file__).parent / "data"

# Define required columns for each file
REQUIRED_COLUMNS = {
    "asset_inventory": [
        "HostName",
        "IP Address"
    ],
    "pam_assets": [
        "Service Type",
        "IP Address",
        "HostName",
        "Status"
    ],
    "edr_assets": [
        "IP Address",
        "HostName",
        "Platform"
    ],
    "edr_windows_assets": [
        "IP Address",
        "HostName"
    ],
    "qualys_assets": [
        "IP Address",
        "HostName",
        "OperatingSystem"
    ],
    "netwrix_assets": [
        "IP Address",
        "HostName"
    ],
    "qualys_windows": [
        "IP Address",
        "HostName"
    ],
    "av_assets": [
        "IP Address",
        "HostName"
    ],
    "cmdb_assets": [
        "IP Address",
        "HostName"
    ],
    "dnac_assets": [
        "IP Address",
    ]
    ,
    "servers_apr26": [
        "IP Address",
        "HostName"
    ]
}

# Map of file identifiers to actual filenames
FILE_MAPPING = {
    "asset_inventory": "Asset invetory.xlsx",
    "pam_assets": "PAM assets.xlsx",
    "edr_assets": "EDR assests.xlsx",
    "edr_windows_assets": "EDR assests.xlsx",
    "qualys_assets": "Qualys Assets.xlsx",
    "qualys_windows": "qualys_windows.xlsx",
    "netwrix_assets": "Netwrix assets.xlsx",
    "av_assets": "AV assets.xlsx",
    "cmdb_assets": "CMDB assets.xlsx",
    "dnac_assets": "DNAC-04-06-2026.xlsx",
    "servers_apr26": "List of Servers - Apr'26.xlsx"
}


def _standardize_ip_hostname_columns(df: pd.DataFrame, file_name: str) -> pd.DataFrame:
    """
    Best-effort standardization for files that may use different column names.
    Ensures output has: 'IP Address' and 'HostName'.
    """
    df = df.copy()

    # Common variants seen across exports
    ip_candidates = [
        'IP Address', 'IP', 'IPAddress', 'IP_Address', 'IPADDRESS', 'IP address'
    ]
    host_candidates = [
        'HostName', 'Hostname', 'HOSTNAME', 'Host Name', 'Device Name', 'Server Name', 'Name'
    ]
    env_candidates = [
        'Environment', 'ENVIRONMENT', 'Env', 'ENV', 'Environment Name'
    ]

    ip_col = next((c for c in ip_candidates if c in df.columns), None)
    host_col = next((c for c in host_candidates if c in df.columns), None)
    env_col = next((c for c in env_candidates if c in df.columns), None)

    if ip_col is None:
        raise ValueError(
            f"Missing required IP column in {file_name}. "
            f"Expected one of {ip_candidates}. Found columns: {list(df.columns)}"
        )

    if ip_col != 'IP Address':
        df = df.rename(columns={ip_col: 'IP Address'})

    if host_col is None:
        # Some lists may be IP-only; create a blank HostName for pipeline compatibility
        df['HostName'] = pd.NA
    elif host_col != 'HostName':
        df = df.rename(columns={host_col: 'HostName'})

    # Optional Environment column (preserve if present)
    if env_col is not None and env_col != 'Environment':
        df = df.rename(columns={env_col: 'Environment'})

    # Clean
    df['IP Address'] = df['IP Address'].astype(str).str.strip().replace('nan', pd.NA)
    df['HostName'] = df['HostName'].astype(str).str.strip().replace('nan', pd.NA)
    if 'Environment' in df.columns:
        df['Environment'] = df['Environment'].astype(str).str.strip().replace('nan', pd.NA)
    return df


def load_servers_apr26() -> pd.DataFrame:
    """
    Load 'List of Servers - Apr'26' and standardize columns to:
    - IP Address
    - HostName
    """
    file_path = DATA_DIR / FILE_MAPPING["servers_apr26"]

    if not file_path.exists():
        raise FileNotFoundError(f"Servers list file not found: {file_path}")

    df = pd.read_excel(file_path)
    df = _standardize_ip_hostname_columns(df, file_path.name)
    validate_columns(df, REQUIRED_COLUMNS["servers_apr26"], file_path.name)
    return df


def validate_columns(df: pd.DataFrame, required_columns: list, file_name: str) -> None:
    """
    Validate that a DataFrame contains all required columns.
    
    Args:
        df: The DataFrame to validate
        required_columns: List of required column names
        file_name: Name of the file being validated (for error messages)
    
    Raises:
        ValueError: If any required columns are missing
    """
    missing_columns = [col for col in required_columns if col not in df.columns]
    
    if missing_columns:
        raise ValueError(
            f"Missing required columns in {file_name}: {missing_columns}. "
            f"Found columns: {list(df.columns)}"
        )


def load_asset_inventory() -> pd.DataFrame:
    """
    Load the Asset Inventory Excel file.
    
    The SIEM Asset Inventory contains separate 'IP Address' and 'HostName' columns.
    Other columns (LogRhythm Entity, Status, Host ID, etc.) are optional and preserved
    but not required for matching operations.
    
    Returns:
        DataFrame containing asset inventory data with cleaned IP Address and HostName fields.
        All other columns from the Excel file are preserved as-is.
    
    Raises:
        FileNotFoundError: If the file doesn't exist
        ValueError: If required columns (HostName, IP Address) are missing
    """
    file_path = DATA_DIR / FILE_MAPPING["asset_inventory"]
    
    if not file_path.exists():
        raise FileNotFoundError(f"Asset inventory file not found: {file_path}")
    
    # Load the Excel file
    df = pd.read_excel(file_path)
    
    # Validate only required columns (HostName and IP Address)
    # Other columns are optional and will be preserved
    validate_columns(df, REQUIRED_COLUMNS["asset_inventory"], file_path.name)
    
    # Clean IP Address and HostName columns (strip whitespace)
    # These are the only columns used for matching
    if 'IP Address' in df.columns:
        df['IP Address'] = df['IP Address'].astype(str).str.strip()
        # Replace 'nan' strings with actual NaN
        df['IP Address'] = df['IP Address'].replace('nan', pd.NA)
    
    if 'HostName' in df.columns:
        df['HostName'] = df['HostName'].astype(str).str.strip()
        # Replace 'nan' strings with actual NaN
        df['HostName'] = df['HostName'].replace('nan', pd.NA)
    
    return df


def load_pam_assets() -> pd.DataFrame:
    """
    Load the PAM Assets Excel file.
    
    Returns:
        DataFrame containing PAM assets data
    
    Raises:
        FileNotFoundError: If the file doesn't exist
        ValueError: If required columns are missing
    """
    file_path = DATA_DIR / FILE_MAPPING["pam_assets"]
    
    if not file_path.exists():
        raise FileNotFoundError(f"PAM assets file not found: {file_path}")
    
    df = pd.read_excel(file_path)
    validate_columns(df, REQUIRED_COLUMNS["pam_assets"], file_path.name)
    
    return df


def load_edr_assets() -> pd.DataFrame:
    """
    Load the EDR Assets Excel file.
    
    Returns:
        DataFrame containing EDR assets data
    
    Raises:
        FileNotFoundError: If the file doesn't exist
        ValueError: If required columns are missing
    """
    file_path = DATA_DIR / FILE_MAPPING["edr_assets"]
    
    if not file_path.exists():
        raise FileNotFoundError(f"EDR assets file not found: {file_path}")
    
    df = pd.read_excel(file_path)
    validate_columns(df, REQUIRED_COLUMNS["edr_assets"], file_path.name)
    
    return df


def load_edr_windows_assets() -> pd.DataFrame:
    """
    Load the EDR Windows assets from the 'assests_windows' sheet inside the EDR Excel file.

    Returns:
        DataFrame with standardized columns:
        - IP Address
        - HostName
    """
    file_path = DATA_DIR / FILE_MAPPING["edr_windows_assets"]

    if not file_path.exists():
        raise FileNotFoundError(f"EDR assets file not found: {file_path}")

    # Your workbook currently has only ['Sheet1'] (per inspection),
    # so fall back to reading the first sheet if the expected sheet doesn't exist.
    try:
        xls = pd.ExcelFile(file_path)
        sheet_names = xls.sheet_names
    except Exception as e:
        raise ValueError(f"Failed to inspect sheets in {file_path.name}: {e}")

    preferred = ["assests_windows", "assets_windows", "Assests_Windows", "Assets_Windows"]
    selected_sheet = None
    for s in preferred:
        if s in sheet_names:
            selected_sheet = s
            break

    if selected_sheet is None:
        # Fallback: use first sheet (often 'Sheet1') and standardize columns
        selected_sheet = sheet_names[0] if sheet_names else None

    if selected_sheet is None:
        raise ValueError(f"No sheets found in {file_path.name}")

    df = pd.read_excel(file_path, sheet_name=selected_sheet)

    # Standardize to IP Address / HostName (best-effort)
    df = _standardize_ip_hostname_columns(df, file_path.name)
    validate_columns(df, REQUIRED_COLUMNS["edr_windows_assets"], file_path.name)
    return df


def load_qualys_assets() -> pd.DataFrame:
    """
    Load the Qualys Assets Excel file.
    
    Returns:
        DataFrame containing Qualys assets data
    
    Raises:
        FileNotFoundError: If the file doesn't exist
        ValueError: If required columns are missing
    """
    file_path = DATA_DIR / FILE_MAPPING["qualys_assets"]
    
    if not file_path.exists():
        raise FileNotFoundError(f"Qualys assets file not found: {file_path}")
    
    df = pd.read_excel(file_path)
    validate_columns(df, REQUIRED_COLUMNS["qualys_assets"], file_path.name)
    
    return df


def load_qualys_windows_assets() -> pd.DataFrame:
    """
    Load and filter Qualys Assets to include only Windows servers.
    
    Filters the Qualys DataFrame to keep only rows where OperatingSystem
    contains "Windows" (case-insensitive match). The original Qualys DataFrame
    is not modified - a filtered copy is returned.
    
    Returns:
        DataFrame containing only Qualys Windows server assets
    
    Raises:
        FileNotFoundError: If the file doesn't exist
        ValueError: If required columns are missing
    """
    # Load the full Qualys assets DataFrame (original is not modified)
    qualys_df = load_qualys_assets()
    
    # Filter for Windows servers: case-insensitive match on OperatingSystem column
    # Keep only rows where OperatingSystem contains "Windows"
    qualys_windows_df = qualys_df[
        qualys_df['OperatingSystem'].astype(str).str.contains('Windows', case=False, na=False)
    ].copy()
    
    return qualys_windows_df


def load_netwrix_assets() -> pd.DataFrame:
    """
    Load the Netwrix Assets Excel file.
    
    Returns:
        DataFrame containing Netwrix assets data
    
    Raises:
        FileNotFoundError: If the file doesn't exist
        ValueError: If required columns are missing
    """
    file_path = DATA_DIR / FILE_MAPPING["netwrix_assets"]
    
    if not file_path.exists():
        raise FileNotFoundError(f"Netwrix assets file not found: {file_path}")
    
    df = pd.read_excel(file_path)
    validate_columns(df, REQUIRED_COLUMNS["netwrix_assets"], file_path.name)
    
    return df


def load_qualys_windows_baseline() -> pd.DataFrame:
    """
    Load the Qualys Windows baseline Excel file.
    
    This file contains a stable list of Qualys Windows servers used specifically
    for Netwrix validation. The file already contains only Windows servers, so
    no filtering is applied.
    
    Returns:
        DataFrame containing Qualys Windows baseline data with columns:
        - IP Address
        - HostName
    
    Raises:
        FileNotFoundError: If the file doesn't exist
        ValueError: If required columns are missing
    """
    file_path = DATA_DIR / FILE_MAPPING["qualys_windows"]
    
    if not file_path.exists():
        raise FileNotFoundError(f"Qualys Windows baseline file not found: {file_path}")
    
    df = pd.read_excel(file_path)
    validate_columns(df, REQUIRED_COLUMNS["qualys_windows"], file_path.name)
    
    # Clean IP Address and HostName columns (strip whitespace)
    if 'IP Address' in df.columns:
        df['IP Address'] = df['IP Address'].astype(str).str.strip()
        df['IP Address'] = df['IP Address'].replace('nan', pd.NA)
    
    if 'HostName' in df.columns:
        df['HostName'] = df['HostName'].astype(str).str.strip()
        df['HostName'] = df['HostName'].replace('nan', pd.NA)
    
    return df


def load_cmdb_assets() -> pd.DataFrame:
    """
    Load the CMDB Assets Excel file.

    Returns:
        DataFrame containing CMDB assets data

    Raises:
        FileNotFoundError: If the file doesn't exist
        ValueError: If required columns are missing
    """
    file_path = DATA_DIR / FILE_MAPPING["cmdb_assets"]

    if not file_path.exists():
        raise FileNotFoundError(f"CMDB assets file not found: {file_path}")

    df = pd.read_excel(file_path)
    validate_columns(df, REQUIRED_COLUMNS["cmdb_assets"], file_path.name)

    # Clean key columns used for matching
    if 'IP Address' in df.columns:
        df['IP Address'] = df['IP Address'].astype(str).str.strip()
        df['IP Address'] = df['IP Address'].replace('nan', pd.NA)
    if 'HostName' in df.columns:
        df['HostName'] = df['HostName'].astype(str).str.strip()
        df['HostName'] = df['HostName'].replace('nan', pd.NA)

    return df


def load_dnac_assets() -> pd.DataFrame:
    """
    Load the DNAC baseline Excel file used for CMDB validation.

    Returns:
        DataFrame containing DNAC baseline assets with required columns:
        - IP Address
        - HostName
    """
    file_path = DATA_DIR / FILE_MAPPING["dnac_assets"]

    if not file_path.exists():
        raise FileNotFoundError(f"DNAC baseline file not found: {file_path}")

    try:
        df = pd.read_excel(file_path)
    except PermissionError as e:
        # Windows/OneDrive often locks Excel files while open or syncing.
        # Return an empty but well-formed DataFrame so the API can still start.
        # CMDB validation will show NOT MATCHED until the file becomes readable.
        print(
            f"Warning: Cannot read DNAC baseline file (permission denied): {file_path}. "
            f"Close the Excel file if it's open, or wait for OneDrive sync to finish. ({e})"
        )
        df = pd.DataFrame(columns=REQUIRED_COLUMNS["dnac_assets"])

    # DNAC export typically doesn't have "HostName"; it uses "Device Name".
    # For CMDB vs DNAC we only require IP Address for matching, but we still
    # materialize a HostName column so the rest of the pipeline remains stable.
    validate_columns(df, REQUIRED_COLUMNS["dnac_assets"], file_path.name)

    if 'HostName' not in df.columns:
        if 'Device Name' in df.columns:
            df['HostName'] = df['Device Name']
        else:
            df['HostName'] = pd.NA

    # Clean key columns used for matching
    if 'IP Address' in df.columns:
        df['IP Address'] = df['IP Address'].astype(str).str.strip()
        df['IP Address'] = df['IP Address'].replace('nan', pd.NA)
    if 'HostName' in df.columns:
        df['HostName'] = df['HostName'].astype(str).str.strip()
        df['HostName'] = df['HostName'].replace('nan', pd.NA)

    return df


def load_av_assets() -> Optional[pd.DataFrame]:
    """
    Load the AV (Antivirus) Assets Excel file.
    
    This function is optional - if the AV assets file doesn't exist,
    it returns None instead of raising an error. This allows the system
    to work without AV data if the file is not available.
    
    Returns:
        DataFrame containing AV assets data with columns:
        - IP Address
        - HostName
        Returns None if the file doesn't exist
    
    Raises:
        ValueError: If required columns are missing (only if file exists)
    """
    file_path = DATA_DIR / FILE_MAPPING["av_assets"]
    
    if not file_path.exists():
        # Return None if file doesn't exist (optional dataset)
        return None
    
    df = pd.read_excel(file_path)
    validate_columns(df, REQUIRED_COLUMNS["av_assets"], file_path.name)
    
    # Clean IP Address and HostName columns (strip whitespace)
    if 'IP Address' in df.columns:
        df['IP Address'] = df['IP Address'].astype(str).str.strip()
        df['IP Address'] = df['IP Address'].replace('nan', pd.NA)
    
    if 'HostName' in df.columns:
        df['HostName'] = df['HostName'].astype(str).str.strip()
        df['HostName'] = df['HostName'].replace('nan', pd.NA)
    
    return df


def load_all_data() -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """
    Load all Excel files at once.
    
    Returns:
        Tuple of DataFrames in the order:
        (asset_inventory, pam_assets, edr_assets, qualys_assets)
    
    Raises:
        FileNotFoundError: If any file doesn't exist
        ValueError: If any required columns are missing
    """
    asset_inventory = load_asset_inventory()
    pam_assets = load_pam_assets()
    edr_assets = load_edr_assets()
    qualys_assets = load_qualys_assets()
    
    return asset_inventory, pam_assets, edr_assets, qualys_assets
