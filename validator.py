"""
Validation module for SIEM Asset validation.

This module orchestrates the matching of security tool assets (PAM, EDR, Qualys)
against SIEM Asset Inventory and exports the results.
"""

import pandas as pd
from pathlib import Path
from typing import Optional, Dict
import json
from data_loader import (
    load_asset_inventory,
    load_pam_assets,
    load_edr_assets,
    load_qualys_assets,
    load_netwrix_assets,
    load_qualys_windows_baseline,
    load_av_assets
)
from matcher import prepare_siem_assets, match_security_assets, match_netwrix_vs_qualys


# Define output directory
OUTPUT_DIR = Path(__file__).parent / "output"
OUTPUT_FILE = OUTPUT_DIR / "validation_results.xlsx"
REASONS_FILE = OUTPUT_DIR / "not_match_reasons.json"


def load_reasons() -> Dict[str, Dict[str, str]]:
    """
    Load not-match reasons from JSON file.
    
    Returns:
        Dictionary with structure: {tool_name: {asset_key: reason}}
    """
    if not REASONS_FILE.exists():
        return {}
    
    try:
        with open(REASONS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    except (json.JSONDecodeError, IOError):
        return {}


def save_reasons(reasons: Dict[str, Dict[str, str]]) -> None:
    """
    Save not-match reasons to JSON file.
    
    Args:
        reasons: Dictionary with structure: {tool_name: {asset_key: reason}}
    """
    REASONS_FILE.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(REASONS_FILE, 'w', encoding='utf-8') as f:
            json.dump(reasons, f, indent=2, ensure_ascii=False)
    except IOError as e:
        print(f"Warning: Failed to save reasons: {e}")


def validate_all_assets(output_path: Optional[Path] = None) -> pd.DataFrame:
    """
    Validate all security tool assets against SIEM Asset Inventory and Netwrix vs Qualys.
    
    This function:
    1. Loads SIEM Asset Inventory and all security tool data
    2. Prepares SIEM assets for matching
    3. Matches PAM, EDR, and Qualys assets against SIEM
    4. Matches Netwrix assets against Qualys Windows assets
    5. Combines all results into a single DataFrame
    6. Exports results to Excel file
    
    Args:
        output_path: Optional path to output Excel file. If None, uses default
            location: output/validation_results.xlsx
    
    Returns:
        DataFrame containing combined validation results with columns:
            - Security Tool: Name of the security tool (PAM, EDR, Qualys, or NETWRIX)
            - IP Address: IP address from security tool
            - HostName: Hostname from security tool
            - Match Status: 'MATCHED' or 'NOT MATCHED'
            - Match Type: 'IP', 'HOSTNAME', 'NORMALIZED', or 'NONE'
            - Matched SIEM Log Host: Original Log Host value from SIEM/Qualys if matched
            - OperatingSystem: OperatingSystem from Qualys (for Netwrix matches only)
    
    Raises:
        FileNotFoundError: If required data files are missing
        ValueError: If data validation fails
        IOError: If output file cannot be written
    
    Example:
        >>> from validator import validate_all_assets
        >>> results = validate_all_assets()
        >>> print(f"Total assets validated: {len(results)}")
        >>> print(results['Match Status'].value_counts())
    """
    # Use default output path if not provided
    if output_path is None:
        output_path = OUTPUT_FILE
    
    # Ensure output directory exists
    output_path.parent.mkdir(parents=True, exist_ok=True)
    
    print("Loading data files...")
    # Load all data
    asset_inventory = load_asset_inventory()
    pam_assets = load_pam_assets()
    edr_assets = load_edr_assets()
    qualys_assets = load_qualys_assets()
    netwrix_assets = load_netwrix_assets()
    qualys_windows_baseline = load_qualys_windows_baseline()
    av_assets = load_av_assets()  # Optional AV dataset
    
    print(f"Loaded {len(asset_inventory)} SIEM assets")
    print(f"Loaded {len(pam_assets)} PAM assets")
    print(f"Loaded {len(edr_assets)} EDR assets")
    print(f"Loaded {len(qualys_assets)} Qualys assets")
    print(f"Loaded {len(netwrix_assets)} Netwrix assets")
    print(f"Loaded {len(qualys_windows_baseline)} Qualys Windows baseline assets")
    if av_assets is not None:
        print(f"Loaded {len(av_assets)} AV assets")
    else:
        print("AV assets file not found (optional)")
    
    # Prepare SIEM assets for matching
    print("\nPreparing SIEM assets for matching...")
    siem_matcher = prepare_siem_assets(asset_inventory)
    
    # Match each security tool
    print("\nMatching security tool assets...")
    
    print("  Matching PAM assets...")
    pam_results = match_security_assets(pam_assets, siem_matcher, 'PAM')
    pam_matched = len(pam_results[pam_results['Match Status'] == 'MATCHED'])
    print(f"    PAM: {pam_matched}/{len(pam_results)} matched")
    
    print("  Matching EDR assets...")
    edr_results = match_security_assets(edr_assets, siem_matcher, 'EDR', av_assets)
    edr_matched = len(edr_results[edr_results['Match Status'] == 'MATCHED'])
    print(f"    EDR: {edr_matched}/{len(edr_results)} matched")
    
    # EDR-specific: Save reasons for assets available in AV
    if 'Reason for Not Matching' in edr_results.columns:
        edr_av_reasons = {}
        for _, row in edr_results[edr_results['Reason for Not Matching'].notna()].iterrows():
            asset_key = str(row['HostName']) if pd.notna(row['HostName']) else str(row['IP Address']) if pd.notna(row['IP Address']) else ''
            if asset_key:
                edr_av_reasons[asset_key] = str(row['Reason for Not Matching'])
        
        if edr_av_reasons:
            reasons = load_reasons()
            if 'EDR' not in reasons:
                reasons['EDR'] = {}
            # Update reasons for EDR assets found in AV (don't overwrite existing reasons)
            for asset_key, reason in edr_av_reasons.items():
                # Only assign if not already set (preserve user-assigned reasons)
                if asset_key not in reasons['EDR'] or not reasons['EDR'][asset_key]:
                    reasons['EDR'][asset_key] = reason
            save_reasons(reasons)
            print(f"    Assigned AV reason to {len(edr_av_reasons)} EDR assets")
    
    print("  Matching Qualys assets...")
    qualys_results = match_security_assets(qualys_assets, siem_matcher, 'Qualys')
    qualys_matched = len(qualys_results[qualys_results['Match Status'] == 'MATCHED'])
    print(f"    Qualys: {qualys_matched}/{len(qualys_results)} matched")
    
    # Match Netwrix vs Qualys Windows baseline
    print("  Matching Netwrix assets vs Qualys Windows baseline...")
    netwrix_results = match_netwrix_vs_qualys(netwrix_assets, qualys_windows_baseline)
    netwrix_matched = len(netwrix_results[netwrix_results['Match Status'] == 'MATCHED'])
    print(f"    Netwrix: {netwrix_matched}/{len(netwrix_results)} matched")
    
    # Standardize Netwrix results columns to match other results format
    # Rename "Matched Qualys HostName" to "Matched SIEM Log Host" for consistency
    # Keep OperatingSystem as additional column
    if 'Matched Qualys HostName' in netwrix_results.columns:
        netwrix_results = netwrix_results.rename(columns={'Matched Qualys HostName': 'Matched SIEM Log Host'})
    
    # Combine all results
    print("\nCombining results...")
    all_results = pd.concat(
        [pam_results, edr_results, qualys_results, netwrix_results],
        ignore_index=True
    )
    
    # Rename 'Tool Name' to 'Security Tool' as requested
    if 'Tool Name' in all_results.columns:
        all_results = all_results.rename(columns={'Tool Name': 'Security Tool'})
    
    # Ensure 'Security Tool' column exists (in case it was already named differently)
    if 'Security Tool' not in all_results.columns:
        # If 'Tool Name' still exists, use it
        if 'Tool Name' in all_results.columns:
            all_results['Security Tool'] = all_results['Tool Name']
        else:
            raise ValueError("Security Tool column not found in results")
    
    # Reorder columns to put Security Tool first
    # Include OperatingSystem if present (from Netwrix results)
    base_columns = ['Security Tool', 'IP Address', 'HostName', 'Match Status', 
                   'Match Type', 'Matched SIEM Log Host']
    if 'OperatingSystem' in all_results.columns:
        column_order = base_columns + ['OperatingSystem']
    else:
        column_order = base_columns
    all_results = all_results[column_order]
    
    # Export to Excel
    print(f"\nExporting results to {output_path}...")
    try:
        all_results.to_excel(output_path, index=False, engine='openpyxl')
        print(f"Successfully exported {len(all_results)} records to {output_path}")
    except Exception as e:
        raise IOError(f"Failed to write output file: {e}")
    
    # Print summary
    print("\n" + "="*60)
    print("Validation Summary")
    print("="*60)
    print(f"Total assets validated: {len(all_results)}")
    print("\nMatch Status by Tool:")
    summary = all_results.groupby(['Security Tool', 'Match Status']).size().unstack(fill_value=0)
    print(summary)
    print("\nMatch Type by Tool:")
    match_type_summary = all_results.groupby(['Security Tool', 'Match Type']).size().unstack(fill_value=0)
    print(match_type_summary)
    print("\nNetwrix validation (vs Qualys Windows):")
    netwrix_summary = netwrix_results.groupby('Match Status').size()
    print(netwrix_summary)
    print("="*60)
    
    return all_results


if __name__ == "__main__":
    # Allow running as a script
    results = validate_all_assets()
    print(f"\nValidation complete! Results saved to {OUTPUT_FILE}")
