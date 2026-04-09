"""
FastAPI application for SIEM Asset validation API.

Provides endpoints to query validation results and summaries.
"""

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Dict, List, Optional
import os
import json
import io
import pandas as pd
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from data_loader import (
    load_asset_inventory,
    load_pam_assets,
    load_edr_assets,
    load_edr_windows_assets,
    load_qualys_assets,
    load_netwrix_assets,
    load_qualys_windows_baseline,
    load_av_assets,
    load_cmdb_assets,
    load_dnac_assets,
    load_servers_apr26
)
from matcher import prepare_siem_assets, match_security_assets, match_netwrix_vs_qualys, SIEMAssetMatcher
from normalizer import normalize_hostname
from normalizer import is_ip_address
from openpyxl.chart import BarChart, Reference
from openpyxl.chart.label import DataLabelList


def _compute_cmdb_not_integrated_validated_with_siem() -> pd.DataFrame:
    """
    Virtual tool dataset:
    Take CMDB assets that are NOT MATCHED vs DNAC, then validate that subset against SIEM Asset Inventory.
    """
    global validation_results, siem_matcher
    if validation_results is None or siem_matcher is None:
        return pd.DataFrame(columns=['Tool Name', 'IP Address', 'HostName', 'Match Status', 'Match Type', 'Matched SIEM Log Host'])

    cmdb_not_integrated = validation_results[
        (validation_results['Security Tool'] == 'CMDB') &
        (validation_results['Match Status'] == 'NOT MATCHED')
    ][['IP Address', 'HostName']].copy()

    if len(cmdb_not_integrated) == 0:
        return pd.DataFrame(columns=['Tool Name', 'IP Address', 'HostName', 'Match Status', 'Match Type', 'Matched SIEM Log Host'])

    # Validate those CMDB-not-integrated assets against SIEM using the standard matching logic
    return match_security_assets(cmdb_not_integrated, siem_matcher, 'CMDB_NOT_INTEGRATED_SIEM')


def _compute_netwrix_validated_with_servers_apr26_not_integrated() -> pd.DataFrame:
    """
    Virtual tool dataset:
    Take SERVERS_APR26 assets that are NOT MATCHED vs SIEM, then validate Netwrix assets against that list.
    """
    global validation_results
    if validation_results is None:
        return pd.DataFrame(columns=['Tool Name', 'IP Address', 'HostName', 'Match Status', 'Match Type', 'Matched SIEM Log Host'])

    servers_not_integrated = validation_results[
        (validation_results['Security Tool'] == 'SERVERS_APR26') &
        (validation_results['Match Status'] == 'NOT MATCHED')
    ][['IP Address', 'HostName']].copy()

    if len(servers_not_integrated) == 0:
        return pd.DataFrame(columns=['Tool Name', 'IP Address', 'HostName', 'Match Status', 'Match Type', 'Matched SIEM Log Host'])

    # Use the not-integrated servers list as the baseline matcher
    baseline_matcher = prepare_siem_assets(servers_not_integrated)
    netwrix_assets = load_netwrix_assets()
    return match_security_assets(netwrix_assets, baseline_matcher, 'NETWRIX_VS_SERVERS_NI')


def _compute_edr_validated_with_servers_apr26_not_integrated() -> pd.DataFrame:
    """
    Virtual tool dataset:
    Take SERVERS_APR26 assets that are NOT MATCHED vs SIEM, then validate EDR assets against that list.
    """
    global validation_results
    if validation_results is None:
        return pd.DataFrame(columns=['Tool Name', 'IP Address', 'HostName', 'Match Status', 'Match Type', 'Matched SIEM Log Host'])

    servers_not_integrated = validation_results[
        (validation_results['Security Tool'] == 'SERVERS_APR26') &
        (validation_results['Match Status'] == 'NOT MATCHED')
    ][['IP Address', 'HostName']].copy()

    if len(servers_not_integrated) == 0:
        return pd.DataFrame(columns=['Tool Name', 'IP Address', 'HostName', 'Match Status', 'Match Type', 'Matched SIEM Log Host'])

    baseline_matcher = prepare_siem_assets(servers_not_integrated)
    edr_assets = load_edr_assets()
    return match_security_assets(edr_assets, baseline_matcher, 'EDR_VS_SERVERS_NI')


def _compute_netwrix_validated_with_edr_windows() -> pd.DataFrame:
    """
    Validate Netwrix assets against EDR Windows baseline (assests_windows sheet).
    Matching order: IP -> exact HostName -> normalized HostName (same as other tools).
    """
    netwrix_assets = load_netwrix_assets()
    edr_win = load_edr_windows_assets()
    baseline_matcher = prepare_siem_assets(edr_win)
    # Simple: IP first, then exact hostname (no normalized step)
    return match_security_assets(netwrix_assets, baseline_matcher, 'NETWRIX_VS_EDR_WINDOWS', allow_normalized_match=False)


def _exists_in_matcher(m: SIEMAssetMatcher, ip: str | None, host: str | None) -> tuple[bool, str]:
    """
    Existence check using the same priority as match_security_assets:
    IP -> exact hostname -> normalized hostname.
    Returns: (matched, match_type)
    """
    ip_val = str(ip).strip() if ip is not None else ""
    host_val = str(host).strip() if host is not None else ""

    if ip_val and is_ip_address(ip_val) and ip_val in m.ip_to_indices:
        return True, "IP"
    if host_val and (host_val in m.exact_hostname_to_indices):
        return True, "HOSTNAME"
    norm = normalize_hostname(host_val) if host_val else ""
    if norm and (not is_ip_address(norm)) and (norm in m.normalized_to_indices):
        return True, "NORMALIZED"
    return False, "NONE"


def _compute_servers_apr26_prod_validated_with_unique_tool_assets() -> List["AssetDetail"]:
    """
    Take Servers Apr'26, filter Environment=PROD, then validate against a unique union list
    derived from all tool asset sources (EDR, PAM, Qualys, CMDB, Netwrix).
    Returns AssetDetail list with per-tool YES/NO columns.
    """
    servers = load_servers_apr26()
    if 'Environment' not in servers.columns:
        raise ValueError("Servers Apr'26 file must contain an Environment column to filter PROD.")

    # Environment in this sheet uses "PRD" (not "PROD")
    servers_prod = servers[servers['Environment'].astype(str).str.upper().str.strip().isin(['PROD', 'PRD'])].copy()

    # Build baseline matchers from tool source datasets
    pam_df = load_pam_assets()[['IP Address', 'HostName']].copy()
    edr_df = load_edr_assets()[['IP Address', 'HostName']].copy()
    qualys_df = load_qualys_assets()[['IP Address', 'HostName']].copy()
    cmdb_df = load_cmdb_assets()[['IP Address', 'HostName']].copy()
    netwrix_df = load_netwrix_assets()[['IP Address', 'HostName']].copy()

    pam_m = prepare_siem_assets(pam_df)
    edr_m = prepare_siem_assets(edr_df)
    qualys_m = prepare_siem_assets(qualys_df)
    cmdb_m = prepare_siem_assets(cmdb_df)
    netwrix_m = prepare_siem_assets(netwrix_df)

    type_rank = {'IP': 4, 'HOSTNAME': 3, 'NORMALIZED': 2, 'NONE': 1}

    assets: List[AssetDetail] = []
    for _, r in servers_prod.iterrows():
        ip = str(r['IP Address']).strip() if pd.notna(r.get('IP Address')) else None
        host = str(r['HostName']).strip() if pd.notna(r.get('HostName')) else None
        env = str(r['Environment']).strip() if pd.notna(r.get('Environment')) else None

        pam_ok, pam_type = _exists_in_matcher(pam_m, ip, host)
        edr_ok, edr_type = _exists_in_matcher(edr_m, ip, host)
        qualys_ok, qualys_type = _exists_in_matcher(qualys_m, ip, host)
        cmdb_ok, cmdb_type = _exists_in_matcher(cmdb_m, ip, host)
        netwrix_ok, netwrix_type = _exists_in_matcher(netwrix_m, ip, host)

        pam = 'YES' if pam_ok else 'NO'
        edr = 'YES' if edr_ok else 'NO'
        qualys = 'YES' if qualys_ok else 'NO'
        cmdb = 'YES' if cmdb_ok else 'NO'
        netwrix = 'YES' if netwrix_ok else 'NO'

        any_yes = pam_ok or edr_ok or qualys_ok or cmdb_ok or netwrix_ok
        status = 'MATCHED' if any_yes else 'NOT MATCHED'

        best_type = 'NONE'
        if any_yes:
            best_type = max(
                [pam_type, edr_type, qualys_type, cmdb_type, netwrix_type],
                key=lambda t: type_rank.get(t, 0)
            )

        assets.append(AssetDetail(
            ip_address=ip,
            hostname=host,
            environment=env,
            pam=pam,
            edr=edr,
            qualys=qualys,
            cmdb=cmdb,
            netwrix=netwrix,
            match_status=status,
            match_type=best_type,
            matched_siem_log_host=None
        ))

    return assets


# Global variable to store validation results
validation_results: Optional[pd.DataFrame] = None
siem_matcher: Optional[SIEMAssetMatcher] = None
asset_inventory_df: Optional[pd.DataFrame] = None

# Path to JSON file for storing not-match reasons
REASONS_FILE = Path(__file__).parent / "output" / "not_match_reasons.json"


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Lifespan context manager to load data at startup and cleanup at shutdown.
    """
    # Startup: Load all data
    print("Loading data at startup...")
    global validation_results, siem_matcher, asset_inventory_df
    
    try:
        # Load all data
        asset_inventory = load_asset_inventory()
        asset_inventory_df = asset_inventory.copy()
        pam_assets = load_pam_assets()
        edr_assets = load_edr_assets()
        qualys_assets = load_qualys_assets()
        netwrix_assets = load_netwrix_assets()
        qualys_windows_baseline = load_qualys_windows_baseline()
        av_assets = load_av_assets()  # Optional AV dataset
        cmdb_assets = load_cmdb_assets()
        dnac_assets = load_dnac_assets()
        
        # Prepare SIEM assets for matching
        siem_matcher = prepare_siem_assets(asset_inventory)
        dnac_matcher = prepare_siem_assets(dnac_assets)
        
        # Match all security tools against SIEM
        pam_results = match_security_assets(pam_assets, siem_matcher, 'PAM')
        edr_results = match_security_assets(edr_assets, siem_matcher, 'EDR', av_assets)
        qualys_results = match_security_assets(qualys_assets, siem_matcher, 'Qualys')
        # CMDB is validated against DNAC baseline (not Asset Inventory)
        cmdb_results = match_security_assets(cmdb_assets, dnac_matcher, 'CMDB', ip_only=True)
        
        # EDR-specific: Save reasons for assets available in AV
        if 'Reason for Not Matching' in edr_results.columns:
            edr_av_reasons = {}
            for _, row in edr_results[edr_results['Reason for Not Matching'].notna()].iterrows():
                asset_key = str(row['HostName']) if pd.notna(row['HostName']) else str(row['IP Address']) if pd.notna(row['IP Address']) else ''
                if asset_key:
                    edr_av_reasons[asset_key] = str(row['Reason for Not Matching'])
            
            if edr_av_reasons:
                # Load existing reasons and merge with new EDR AV reasons
                reasons = load_reasons()
                if 'EDR' not in reasons:
                    reasons['EDR'] = {}
                # Update reasons for EDR assets found in AV (don't overwrite existing reasons)
                for asset_key, reason in edr_av_reasons.items():
                    # Only assign if not already set (preserve user-assigned reasons)
                    if asset_key not in reasons['EDR'] or not reasons['EDR'][asset_key]:
                        reasons['EDR'][asset_key] = reason
                save_reasons(reasons)
        
        # Match Netwrix vs Qualys Windows baseline
        netwrix_results = match_netwrix_vs_qualys(netwrix_assets, qualys_windows_baseline)
        
        # Standardize Netwrix results columns to match other results format
        # Rename "Matched Qualys HostName" to "Matched SIEM Log Host" for consistency
        if 'Matched Qualys HostName' in netwrix_results.columns:
            netwrix_results = netwrix_results.rename(columns={'Matched Qualys HostName': 'Matched SIEM Log Host'})
        
        # Combine all results
        all_results = pd.concat(
            [pam_results, edr_results, qualys_results, cmdb_results, netwrix_results],
            ignore_index=True
        )
        
        # Rename 'Tool Name' to 'Security Tool'
        if 'Tool Name' in all_results.columns:
            all_results = all_results.rename(columns={'Tool Name': 'Security Tool'})
        
        # Ensure 'Security Tool' column exists
        if 'Security Tool' not in all_results.columns:
            if 'Tool Name' in all_results.columns:
                all_results['Security Tool'] = all_results['Tool Name']
        
        validation_results = all_results
        
        # Ensure column order matches dashboard exactly (but keep optional extra columns if present)
        base_columns = ['Security Tool', 'IP Address', 'HostName', 'Match Status',
                       'Match Type', 'Matched SIEM Log Host']
        optional_columns = []
        # Netwrix-only optional column
        if 'OperatingSystem' in validation_results.columns:
            optional_columns.append('OperatingSystem')
        # Servers-Apr'26 optional column
        if 'Environment' in validation_results.columns:
            optional_columns.append('Environment')
        validation_results = validation_results[base_columns + optional_columns]
        
        # Export to Excel using the EXACT same DataFrame that the API serves
        # This ensures Excel export always matches dashboard data
        output_dir = Path(__file__).parent / "output"
        output_dir.mkdir(parents=True, exist_ok=True)
        output_file = output_dir / "validation_results.xlsx"
        
        try:
            validation_results.to_excel(output_file, index=False, engine='openpyxl')
            print(f"Excel export generated: {output_file} ({len(validation_results)} records)")
        except Exception as e:
            print(f"Warning: Failed to export Excel file: {e}")
            # Don't fail startup if export fails, but log the error
        
        print(f"Data loaded successfully. Total records: {len(validation_results)}")
        print("API ready to serve requests.")
        
    except Exception as e:
        print(f"Error loading data at startup: {e}")
        raise
    
    yield
    
    # Shutdown: cleanup (if needed)
    print("Shutting down API...")


# Create FastAPI app with lifespan
app = FastAPI(
    title="SIEM Asset Validation API",
    description="API for querying SIEM asset validation results",
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware to allow dashboard to fetch data
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # In production, specify exact origins
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount frontend folder as static files
frontend_path = Path(__file__).parent / "frontend"
app.mount("/static", StaticFiles(directory=str(frontend_path)), name="static")

# Serve dashboard.html at root
@app.get("/")
async def read_root():
    """Serve the dashboard HTML at root path."""
    dashboard_file = frontend_path / "dashboard.html"
    if dashboard_file.exists():
        return FileResponse(str(dashboard_file))
    else:
        raise HTTPException(status_code=404, detail="Dashboard not found")


# Pydantic models for responses
class ToolSummary(BaseModel):
    """Summary for a single security tool."""
    tool_name: str
    total_assets: int
    integrated_count: int
    not_integrated_count: int


class SummaryResponse(BaseModel):
    """Response model for /summary endpoint."""
    tools: List[ToolSummary]
    total_assets: int
    total_integrated: int
    total_not_integrated: int


class AssetDetail(BaseModel):
    """Detail record for a single asset."""
    ip_address: Optional[str]
    hostname: Optional[str]
    environment: Optional[str] = None
    pam: Optional[str] = None
    edr: Optional[str] = None
    qualys: Optional[str] = None
    cmdb: Optional[str] = None
    netwrix: Optional[str] = None
    match_status: str
    match_type: str
    matched_siem_log_host: Optional[str]


class DetailsResponse(BaseModel):
    """Response model for /details/{tool_name} endpoint."""
    tool_name: str
    total_assets: int
    integrated_count: int
    not_integrated_count: int
    assets: List[AssetDetail]


class ReasonRequest(BaseModel):
    """Request model for POST /reasons endpoint."""
    tool: str
    asset_key: str
    reason: str


class ReasonResponse(BaseModel):
    """Response model for GET /reasons/{tool_name} endpoint."""
    tool: str
    reasons: Dict[str, str]  # asset_key -> reason


class ReasonSummaryResponse(BaseModel):
    """Response model for GET /reason-summary/{tool_name} endpoint."""
    tool: str
    total_not_matched: int
    breakdown: Dict[str, int]  # reason -> count


@app.get("/summary", response_model=SummaryResponse)
async def get_summary():
    """
    Get summary of validation results for all security tools.
    
    Returns:
        SummaryResponse with:
        - Total assets per tool
        - Integrated (MATCHED) count per tool
        - Not integrated (NOT MATCHED) count per tool
        - Overall totals
    """
    if validation_results is None:
        raise HTTPException(status_code=503, detail="Data not loaded. Please try again later.")
    
    # Group by Security Tool and Match Status
    summary_data = validation_results.groupby(['Security Tool', 'Match Status']).size().unstack(fill_value=0)
    
    # Prepare tool summaries
    tools = []
    total_assets = 0
    total_integrated = 0
    total_not_integrated = 0
    
    for tool_name in ['PAM', 'EDR', 'Qualys', 'CMDB', 'NETWRIX']:
        tool_data = validation_results[validation_results['Security Tool'] == tool_name]
        total = len(tool_data)
        integrated = len(tool_data[tool_data['Match Status'] == 'MATCHED'])
        not_integrated = len(tool_data[tool_data['Match Status'] == 'NOT MATCHED'])
        
        tools.append(ToolSummary(
            tool_name=tool_name,
            total_assets=total,
            integrated_count=integrated,
            not_integrated_count=not_integrated
        ))
        
        total_assets += total
        total_integrated += integrated
        total_not_integrated += not_integrated
    
    return SummaryResponse(
        tools=tools,
        total_assets=total_assets,
        total_integrated=total_integrated,
        total_not_integrated=total_not_integrated
    )


@app.get("/details/{tool_name}", response_model=DetailsResponse)
async def get_details(tool_name: str):
    """
    Get detailed validation results for a specific security tool.
    
    Args:
        tool_name: Name of the security tool (PAM, EDR, Qualys, or NETWRIX)
    
    Returns:
        DetailsResponse with:
        - Tool name
        - Total assets count
        - Integrated (MATCHED) count
        - Not integrated (NOT MATCHED) count
        - List of all assets with their validation details
    """
    if validation_results is None:
        raise HTTPException(status_code=503, detail="Data not loaded. Please try again later.")
    
    # Normalize tool name (case-insensitive)
    tool_name_upper = tool_name.upper()
    
    # Handle case variations
    tool_mapping = {
        'PAM': 'PAM',
        'EDR': 'EDR',
        'QUALYS': 'Qualys',
        'QUALY': 'Qualys',
        'CMDB': 'CMDB',
        'SERVERS_APR26': 'SERVERS_APR26',
        'SERVERSAPR26': 'SERVERS_APR26',
        'CMDB_NOT_INTEGRATED_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
        'NETWRIX_VS_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
        'NETWRIX_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
        'EDR_VS_SERVERS_NI': 'EDR_VS_SERVERS_NI',
        'EDR_SERVERS_NI': 'EDR_VS_SERVERS_NI',
        'NETWRIX_VS_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
        'NETWRIX_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
        'NETWRIX': 'NETWRIX'
    }

    # Special tool: Servers Apr'26 (PROD only) validated against unique union of tool assets
    if tool_name_upper in ('SERVERS_APR26', 'SERVERSAPR26'):
        assets = _compute_servers_apr26_prod_validated_with_unique_tool_assets()
        total = len(assets)
        integrated = sum(1 for a in assets if a.match_status == 'MATCHED')
        not_integrated = total - integrated
        return DetailsResponse(
            tool_name='SERVERS_APR26',
            total_assets=total,
            integrated_count=integrated,
            not_integrated_count=not_integrated,
            assets=assets
        )

    # Special virtual tool: OVERALL = merged + deduplicated view across tools
    if tool_name_upper in ('OVERALL', 'ALL'):
        if asset_inventory_df is None or siem_matcher is None:
            raise HTTPException(status_code=503, detail="Asset inventory not loaded.")

        # OVERALL is a source-of-truth view keyed by Asset Inventory servers.
        inv = asset_inventory_df.copy()

        # Precompute per-tool "validated" sets from existing results
        def _matched_hosts(tool: str) -> set:
            td = validation_results[
                (validation_results['Security Tool'] == tool) &
                (validation_results['Match Status'] == 'MATCHED')
            ]
            return set(td['Matched SIEM Log Host'].dropna().astype(str))

        pam_hosts = _matched_hosts('PAM')
        edr_hosts = _matched_hosts('EDR')
        qualys_hosts = _matched_hosts('Qualys')

        # CMDB column in OVERALL: whether CMDB IP exists in Asset Inventory (IP-only presence)
        try:
            cmdb_assets_df = load_cmdb_assets()
            cmdb_ip_set = set(cmdb_assets_df['IP Address'].dropna().astype(str).str.strip())
        except Exception:
            cmdb_ip_set = set()
        inv_ip_set = set(siem_matcher.ip_to_indices.keys())

        # Netwrix column: validated against qualys_windows; represent presence by matched Netwrix IPs
        netwrix_matched_ips = set(
            validation_results[
                (validation_results['Security Tool'] == 'NETWRIX') &
                (validation_results['Match Status'] == 'MATCHED')
            ]['IP Address'].dropna().astype(str).str.strip()
        )

        # For OVERALL Match Type, pick the best match type among matched tools for that inventory hostname.
        type_rank = {'IP': 4, 'HOSTNAME': 3, 'NORMALIZED': 2}
        def _best_type_for_host(host: str) -> str:
            rows = validation_results[
                (validation_results['Match Status'] == 'MATCHED') &
                (validation_results['Matched SIEM Log Host'].astype(str) == host)
            ]
            if len(rows) == 0:
                return 'NONE'
            best = 'NONE'
            best_rank = 0
            for t in rows['Match Type'].astype(str).tolist():
                r = type_rank.get(t.upper(), 0)
                if r > best_rank:
                    best_rank = r
                    best = t.upper()
            return best

        assets: List[AssetDetail] = []
        for _, r in inv.iterrows():
            host = str(r['HostName']).strip() if pd.notna(r.get('HostName')) else ""
            ip = str(r['IP Address']).strip() if pd.notna(r.get('IP Address')) else ""

            pam_yes = 'YES' if host and host in pam_hosts else 'NO'
            edr_yes = 'YES' if host and host in edr_hosts else 'NO'
            qualys_yes = 'YES' if host and host in qualys_hosts else 'NO'
            cmdb_yes = 'YES' if ip and (ip in inv_ip_set) and (ip in cmdb_ip_set) else 'NO'
            netwrix_yes = 'YES' if ip and ip in netwrix_matched_ips else 'NO'

            any_yes = (pam_yes == 'YES' or edr_yes == 'YES' or qualys_yes == 'YES' or cmdb_yes == 'YES' or netwrix_yes == 'YES')
            status = 'MATCHED' if any_yes else 'NOT MATCHED'
            mtype = _best_type_for_host(host) if status == 'MATCHED' else 'NONE'

            assets.append(AssetDetail(
                ip_address=ip or None,
                hostname=host or None,
                pam=pam_yes,
                edr=edr_yes,
                qualys=qualys_yes,
                cmdb=cmdb_yes,
                netwrix=netwrix_yes,
                match_status=status,
                match_type=mtype,
                matched_siem_log_host=None
            ))

        total = len(assets)
        integrated = sum(1 for a in assets if a.match_status == 'MATCHED')
        not_integrated = total - integrated

        return DetailsResponse(
            tool_name='OVERALL',
            total_assets=total,
            integrated_count=integrated,
            not_integrated_count=not_integrated,
            assets=assets
        )

    # Special virtual tool: CMDB assets NOT integrated with DNAC, revalidated against SIEM
    if tool_name_upper in ('CMDB_NOT_INTEGRATED_SIEM', 'CMDB_NI_SIEM'):
        virtual_df = _compute_cmdb_not_integrated_validated_with_siem()

        total = len(virtual_df)
        integrated = len(virtual_df[virtual_df['Match Status'] == 'MATCHED'])
        not_integrated = len(virtual_df[virtual_df['Match Status'] == 'NOT MATCHED'])

        assets: List[AssetDetail] = []
        for _, row in virtual_df.iterrows():
            assets.append(AssetDetail(
                ip_address=str(row['IP Address']) if pd.notna(row['IP Address']) else None,
                hostname=str(row['HostName']) if pd.notna(row['HostName']) else None,
                match_status=str(row['Match Status']),
                match_type=str(row['Match Type']),
                matched_siem_log_host=str(row['Matched SIEM Log Host']) if pd.notna(row['Matched SIEM Log Host']) else None
            ))

        return DetailsResponse(
            tool_name='CMDB_NOT_INTEGRATED_SIEM',
            total_assets=total,
            integrated_count=integrated,
            not_integrated_count=not_integrated,
            assets=assets
        )

    # Special virtual tool: Netwrix assets validated against SERVERS_APR26 not-integrated baseline
    if tool_name_upper in ('NETWRIX_VS_SERVERS_NI', 'NETWRIX_SERVERS_NI'):
        virtual_df = _compute_netwrix_validated_with_servers_apr26_not_integrated()

        total = len(virtual_df)
        integrated = len(virtual_df[virtual_df['Match Status'] == 'MATCHED'])
        not_integrated = len(virtual_df[virtual_df['Match Status'] == 'NOT MATCHED'])

        assets: List[AssetDetail] = []
        for _, row in virtual_df.iterrows():
            assets.append(AssetDetail(
                ip_address=str(row['IP Address']) if pd.notna(row['IP Address']) else None,
                hostname=str(row['HostName']) if pd.notna(row['HostName']) else None,
                match_status=str(row['Match Status']),
                match_type=str(row['Match Type']),
                matched_siem_log_host=str(row['Matched SIEM Log Host']) if pd.notna(row['Matched SIEM Log Host']) else None
            ))

        return DetailsResponse(
            tool_name='NETWRIX_VS_SERVERS_NI',
            total_assets=total,
            integrated_count=integrated,
            not_integrated_count=not_integrated,
            assets=assets
        )

    # Special virtual tool: EDR assets validated against SERVERS_APR26 not-integrated baseline
    if tool_name_upper in ('EDR_VS_SERVERS_NI', 'EDR_SERVERS_NI'):
        virtual_df = _compute_edr_validated_with_servers_apr26_not_integrated()

        total = len(virtual_df)
        integrated = len(virtual_df[virtual_df['Match Status'] == 'MATCHED'])
        not_integrated = len(virtual_df[virtual_df['Match Status'] == 'NOT MATCHED'])

        assets: List[AssetDetail] = []
        for _, row in virtual_df.iterrows():
            assets.append(AssetDetail(
                ip_address=str(row['IP Address']) if pd.notna(row['IP Address']) else None,
                hostname=str(row['HostName']) if pd.notna(row['HostName']) else None,
                match_status=str(row['Match Status']),
                match_type=str(row['Match Type']),
                matched_siem_log_host=str(row['Matched SIEM Log Host']) if pd.notna(row['Matched SIEM Log Host']) else None
            ))

        return DetailsResponse(
            tool_name='EDR_VS_SERVERS_NI',
            total_assets=total,
            integrated_count=integrated,
            not_integrated_count=not_integrated,
            assets=assets
        )

    # Special virtual tool: Netwrix assets validated against EDR Windows baseline sheet
    if tool_name_upper in ('NETWRIX_VS_EDR_WINDOWS', 'NETWRIX_EDR_WINDOWS'):
        virtual_df = _compute_netwrix_validated_with_edr_windows()

        total = len(virtual_df)
        integrated = len(virtual_df[virtual_df['Match Status'] == 'MATCHED'])
        not_integrated = len(virtual_df[virtual_df['Match Status'] == 'NOT MATCHED'])

        assets: List[AssetDetail] = []
        for _, row in virtual_df.iterrows():
            assets.append(AssetDetail(
                ip_address=str(row['IP Address']) if pd.notna(row['IP Address']) else None,
                hostname=str(row['HostName']) if pd.notna(row['HostName']) else None,
                match_status=str(row['Match Status']),
                match_type=str(row['Match Type']),
                matched_siem_log_host=str(row['Matched SIEM Log Host']) if pd.notna(row['Matched SIEM Log Host']) else None
            ))

        return DetailsResponse(
            tool_name='NETWRIX_VS_EDR_WINDOWS',
            total_assets=total,
            integrated_count=integrated,
            not_integrated_count=not_integrated,
            assets=assets
        )

    normalized_tool = tool_mapping.get(tool_name_upper)
    if normalized_tool is None:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid tool name: {tool_name}. Valid options are: PAM, EDR, Qualys, CMDB, NETWRIX, OVERALL"
        )
    
    # Filter results for the specified tool
    tool_data = validation_results[validation_results['Security Tool'] == normalized_tool].copy()
    
    if len(tool_data) == 0:
        raise HTTPException(
            status_code=404,
            detail=f"No data found for tool: {normalized_tool}"
        )
    
    # Calculate counts
    total = len(tool_data)
    integrated = len(tool_data[tool_data['Match Status'] == 'MATCHED'])
    not_integrated = len(tool_data[tool_data['Match Status'] == 'NOT MATCHED'])
    
    # Convert to list of AssetDetail objects
    assets = []
    for _, row in tool_data.iterrows():
        assets.append(AssetDetail(
            ip_address=str(row['IP Address']) if pd.notna(row['IP Address']) else None,
            hostname=str(row['HostName']) if pd.notna(row['HostName']) else None,
            environment=str(row['Environment']) if 'Environment' in tool_data.columns and pd.notna(row.get('Environment')) else None,
            match_status=str(row['Match Status']),
            match_type=str(row['Match Type']),
            matched_siem_log_host=str(row['Matched SIEM Log Host']) if pd.notna(row['Matched SIEM Log Host']) else None
        ))
    
    return DetailsResponse(
        tool_name=normalized_tool,
        total_assets=total,
        integrated_count=integrated,
        not_integrated_count=not_integrated,
        assets=assets
    )


@app.get("/export")
async def export_validation_results():
    """
    Export validation results to Excel file.
    
    Regenerates the Excel file from the current validation_results DataFrame
    to ensure it matches exactly what the dashboard API is serving.
    
    Returns:
        FileResponse with the Excel file for download
    
    Raises:
        HTTPException: If data is not loaded or export fails
    """
    if validation_results is None:
        raise HTTPException(status_code=503, detail="Data not loaded. Please try again later.")
    
    output_dir = Path(__file__).parent / "output"
    output_dir.mkdir(parents=True, exist_ok=True)
    output_file = output_dir / "validation_results.xlsx"
    
    try:
        # Ensure column order matches dashboard exactly
        # Include OperatingSystem if present (from Netwrix results)
        base_columns = ['Security Tool', 'IP Address', 'HostName', 'Match Status', 
                       'Match Type', 'Matched SIEM Log Host']
        if 'OperatingSystem' in validation_results.columns:
            column_order = base_columns + ['OperatingSystem']
        else:
            column_order = base_columns
        export_df = validation_results[column_order].copy()
        
        # Export to Excel using the EXACT same DataFrame that the API serves
        export_df.to_excel(output_file, index=False, engine='openpyxl')
        
        # Return the file for download
        if output_file.exists():
            return FileResponse(
                str(output_file),
                media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
                filename='validation_results.xlsx'
            )
        else:
            raise HTTPException(status_code=500, detail="Failed to generate Excel file")
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export Excel file: {str(e)}")


@app.get("/export/netwrix-vs-edr-windows")
async def export_netwrix_vs_edr_windows():
    """
    Generate and download an Excel report for Netwrix validated against EDR Windows assets.
    """
    try:
        results = _compute_netwrix_validated_with_edr_windows()

        # Standardize for export (match dashboard columns)
        if 'Tool Name' in results.columns:
            results = results.rename(columns={'Tool Name': 'Security Tool'})
        if 'Security Tool' not in results.columns:
            results['Security Tool'] = 'NETWRIX_VS_EDR_WINDOWS'

        base_cols = ['Security Tool', 'IP Address', 'HostName', 'Match Status', 'Match Type', 'Matched SIEM Log Host']
        for c in base_cols:
            if c not in results.columns:
                results[c] = None
        export_df = results[base_cols].copy()

        out_dir = Path(__file__).parent / "output"
        out_dir.mkdir(parents=True, exist_ok=True)
        ts = pd.Timestamp.now().strftime("%Y%m%d_%H%M%S")
        out_file = out_dir / f"NETWRIX_validated_with_EDR_Windows_{ts}.xlsx"
        export_df.to_excel(out_file, index=False, engine='openpyxl')

        return FileResponse(
            str(out_file),
            media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            filename=out_file.name
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export Netwrix vs EDR Windows report: {str(e)}")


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
    # Ensure output directory exists
    REASONS_FILE.parent.mkdir(parents=True, exist_ok=True)
    
    try:
        with open(REASONS_FILE, 'w', encoding='utf-8') as f:
            json.dump(reasons, f, indent=2, ensure_ascii=False)
    except IOError as e:
        raise HTTPException(status_code=500, detail=f"Failed to save reasons: {str(e)}")


@app.get("/reasons/{tool_name}", response_model=ReasonResponse)
async def get_reasons(tool_name: str):
    """
    Get stored not-match reasons for a specific tool.
    
    Args:
        tool_name: Name of the security tool (PAM, EDR, Qualys, or NETWRIX)
    
    Returns:
        ReasonResponse with tool name and dictionary of asset_key -> reason mappings
    """
    reasons = load_reasons()
    
    # Normalize tool name (case-insensitive)
    tool_name_upper = tool_name.upper()
    tool_mapping = {
        'PAM': 'PAM',
        'EDR': 'EDR',
        'QUALYS': 'Qualys',
        'QUALY': 'Qualys',
        'CMDB': 'CMDB',
        'SERVERS_APR26': 'SERVERS_APR26',
        'SERVERSAPR26': 'SERVERS_APR26',
        'CMDB_NOT_INTEGRATED_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
        'CMDB_NI_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
        'NETWRIX_VS_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
        'NETWRIX_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
        'EDR_VS_SERVERS_NI': 'EDR_VS_SERVERS_NI',
        'EDR_SERVERS_NI': 'EDR_VS_SERVERS_NI',
        'NETWRIX_VS_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
        'NETWRIX_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
        'OVERALL': 'OVERALL',
        'NETWRIX': 'NETWRIX'
    }
    
    normalized_tool = tool_mapping.get(tool_name_upper, tool_name)

    if normalized_tool == 'OVERALL':
        # Merge reasons across tools (best-effort) so OVERALL filters work
        merged: Dict[str, str] = {}
        for t in ['PAM', 'EDR', 'Qualys', 'CMDB', 'NETWRIX']:
            for k, v in reasons.get(t, {}).items():
                if k and v and k not in merged:
                    merged[k] = v
        # Include any reasons explicitly saved under OVERALL as overrides
        for k, v in reasons.get('OVERALL', {}).items():
            if k and v:
                merged[k] = v
        tool_reasons = merged
    else:
        tool_reasons = reasons.get(normalized_tool, {})
    
    return ReasonResponse(tool=normalized_tool, reasons=tool_reasons)


@app.post("/reasons")
async def save_reason(request: ReasonRequest):
    """
    Save or update a not-match reason for a specific asset.
    
    Args:
        request: ReasonRequest with tool, asset_key, and reason
    
    Returns:
        Success message
    """
    # Normalize tool name (case-insensitive)
    tool_name_upper = request.tool.upper()
    tool_mapping = {
        'PAM': 'PAM',
        'EDR': 'EDR',
        'QUALYS': 'Qualys',
        'QUALY': 'Qualys',
        'CMDB': 'CMDB',
        'SERVERS_APR26': 'SERVERS_APR26',
        'SERVERSAPR26': 'SERVERS_APR26',
        'CMDB_NOT_INTEGRATED_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
        'CMDB_NI_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
        'NETWRIX_VS_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
        'NETWRIX_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
        'EDR_VS_SERVERS_NI': 'EDR_VS_SERVERS_NI',
        'EDR_SERVERS_NI': 'EDR_VS_SERVERS_NI',
        'NETWRIX_VS_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
        'NETWRIX_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
        'OVERALL': 'OVERALL',
        'NETWRIX': 'NETWRIX'
    }
    
    normalized_tool = tool_mapping.get(tool_name_upper, request.tool)
    
    # Load existing reasons
    reasons = load_reasons()
    
    # Initialize tool entry if it doesn't exist
    if normalized_tool not in reasons:
        reasons[normalized_tool] = {}
    
    # Save/update reason for this asset
    reasons[normalized_tool][request.asset_key] = request.reason
    
    # Save to file
    save_reasons(reasons)
    
    return {"message": "Reason saved successfully", "tool": normalized_tool, "asset_key": request.asset_key}


@app.get("/reason-summary/{tool_name}", response_model=ReasonSummaryResponse)
async def get_reason_summary(tool_name: str):
    """
    Get summary of not-match reasons for a specific tool.
    
    Counts occurrences of each reason for assets with match_status == "NOT MATCHED".
    Assets without a stored reason are counted as "NA".
    
    Args:
        tool_name: Name of the security tool (PAM, EDR, Qualys, or NETWRIX)
    
    Returns:
        ReasonSummaryResponse with:
        - tool name
        - total_not_matched count
        - breakdown dictionary mapping reason -> count
    """
    if validation_results is None:
        raise HTTPException(status_code=503, detail="Data not loaded. Please try again later.")
    
    # Normalize tool name (case-insensitive)
    tool_name_upper = tool_name.upper()
    tool_mapping = {
        'PAM': 'PAM',
        'EDR': 'EDR',
        'QUALYS': 'Qualys',
        'QUALY': 'Qualys',
        'CMDB': 'CMDB',
        'SERVERS_APR26': 'SERVERS_APR26',
        'SERVERSAPR26': 'SERVERS_APR26',
        'CMDB_NOT_INTEGRATED_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
        'CMDB_NI_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
        'NETWRIX_VS_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
        'NETWRIX_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
        'EDR_VS_SERVERS_NI': 'EDR_VS_SERVERS_NI',
        'EDR_SERVERS_NI': 'EDR_VS_SERVERS_NI',
        'NETWRIX_VS_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
        'NETWRIX_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
        'OVERALL': 'OVERALL',
        'NETWRIX': 'NETWRIX'
    }

    normalized_tool = tool_mapping.get(tool_name_upper)
    if normalized_tool is None:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid tool name: {tool_name}. Valid options are: PAM, EDR, Qualys, CMDB, NETWRIX, OVERALL"
        )

    if normalized_tool == 'OVERALL':
        # Build OVERALL view and calculate reasons across merged tools
        base_tools = ['PAM', 'EDR', 'Qualys', 'CMDB', 'NETWRIX']
        tool_data = validation_results[validation_results['Security Tool'].isin(base_tools)].copy()
    elif normalized_tool == 'CMDB_NOT_INTEGRATED_SIEM':
        tool_data = _compute_cmdb_not_integrated_validated_with_siem()
    elif normalized_tool == 'NETWRIX_VS_SERVERS_NI':
        tool_data = _compute_netwrix_validated_with_servers_apr26_not_integrated()
    elif normalized_tool == 'EDR_VS_SERVERS_NI':
        tool_data = _compute_edr_validated_with_servers_apr26_not_integrated()
    elif normalized_tool == 'NETWRIX_VS_EDR_WINDOWS':
        tool_data = _compute_netwrix_validated_with_edr_windows()
    else:
        tool_data = validation_results[validation_results['Security Tool'] == normalized_tool].copy()

    not_matched_data = tool_data[tool_data['Match Status'] == 'NOT MATCHED'].copy()
    
    total_not_matched = len(not_matched_data)
    
    # Load stored reasons
    reasons = load_reasons()
    if normalized_tool == 'OVERALL':
        tool_reasons = {}
        for t in ['PAM', 'EDR', 'Qualys', 'CMDB', 'NETWRIX', 'OVERALL']:
            tool_reasons.update({k: v for k, v in reasons.get(t, {}).items() if k and v})
    else:
        tool_reasons = reasons.get(normalized_tool, {})
    
    # Count reasons
    breakdown = {}
    na_count = 0
    
    for _, row in not_matched_data.iterrows():
        # Generate asset key (same logic as frontend: hostname or IP)
        asset_key = str(row['HostName']) if pd.notna(row['HostName']) else str(row['IP Address']) if pd.notna(row['IP Address']) else ''
        
        # Get reason for this asset
        reason = tool_reasons.get(asset_key, 'NA')
        
        if reason == 'NA' or reason == '':
            na_count += 1
        else:
            breakdown[reason] = breakdown.get(reason, 0) + 1
    
    # Add NA count if there are any
    if na_count > 0:
        breakdown['NA'] = na_count
    
    return ReasonSummaryResponse(
        tool=normalized_tool,
        total_not_matched=total_not_matched,
        breakdown=breakdown
    )


class ExportRequest(BaseModel):
    """Request model for POST /export endpoint."""
    tool: str
    data: List[Dict[str, Optional[str]]]  # Array of filtered row data (may include optional fields like 'environment')


@app.post("/export")
async def export_filtered_data(request: ExportRequest):
    """
    Export filtered table data to Excel file.
    
    Accepts filtered table rows and generates an Excel file with:
    - All columns from the table
    - "Reason for Not Matching" column (with "NA" for empty/null values)
    
    Args:
        request: ExportRequest with tool name and array of filtered row data
    
    Returns:
        FileResponse with the Excel file for download
    
    Raises:
        HTTPException: If export fails
    """
    try:
        if validation_results is None:
            raise HTTPException(status_code=503, detail="Data not loaded. Please try again later.")

        # Normalize tool name
        tool_name_upper = request.tool.upper()
        tool_mapping = {
            'PAM': 'PAM',
            'EDR': 'EDR',
            'QUALYS': 'Qualys',
            'QUALY': 'Qualys',
            'CMDB': 'CMDB',
            'SERVERS_APR26': 'SERVERS_APR26',
            'SERVERSAPR26': 'SERVERS_APR26',
            'CMDB_NOT_INTEGRATED_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
            'CMDB_NI_SIEM': 'CMDB_NOT_INTEGRATED_SIEM',
            'NETWRIX_VS_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
            'NETWRIX_SERVERS_NI': 'NETWRIX_VS_SERVERS_NI',
            'EDR_VS_SERVERS_NI': 'EDR_VS_SERVERS_NI',
            'EDR_SERVERS_NI': 'EDR_VS_SERVERS_NI',
            'NETWRIX_VS_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
            'NETWRIX_EDR_WINDOWS': 'NETWRIX_VS_EDR_WINDOWS',
            'OVERALL': 'OVERALL',
            'NETWRIX': 'NETWRIX'
        }
        normalized_tool = tool_mapping.get(tool_name_upper, request.tool)
        
        # Load stored reasons for this tool
        reasons = load_reasons()
        tool_reasons = reasons.get(normalized_tool, {})
        
        # Convert data to DataFrame
        df_data = []
        for row in request.data:
            # Generate asset key (hostname or IP address)
            asset_key = row.get('hostname') or row.get('ip_address') or ''
            
            # Get reason for this asset
            reason = tool_reasons.get(asset_key, 'NA')
            if not reason or reason == '':
                reason = 'NA'
            
            # Build row data with reason column
            row_data = {
                'HostName': row.get('hostname', ''),
                'IP Address': row.get('ip_address', ''),
                'Environment': row.get('environment', '') or '',
                'PAM': row.get('pam', '') or '',
                'EDR': row.get('edr', '') or '',
                'Qualys': row.get('qualys', '') or '',
                'CMDB': row.get('cmdb', '') or '',
                'Netwrix': row.get('netwrix', '') or '',
                'Match Status': row.get('match_status', ''),
                'Match Type': row.get('match_type', ''),
                'Matched SIEM Log Host': row.get('matched_siem_log_host', ''),
                'Reason for Not Matching': reason if row.get('match_status') == 'NOT MATCHED' else '-'
            }
            df_data.append(row_data)
        
        # Create DataFrame
        export_df = pd.DataFrame(df_data)

        # Build summary counts for the SELECTED tool only (independent of current filters/exported rows)
        if normalized_tool == 'OVERALL':
            # Recompute OVERALL the same way as /details/OVERALL (dedupe + prefer MATCHED)
            base_tools = ['PAM', 'EDR', 'Qualys', 'CMDB', 'NETWRIX']
            df = validation_results[validation_results['Security Tool'].isin(base_tools)].copy()

            def _clean_str(v: object) -> str:
                if v is None or (isinstance(v, float) and pd.isna(v)) or pd.isna(v):
                    return ""
                return str(v).strip()

            df['_ip'] = df['IP Address'].apply(_clean_str)
            df['_host'] = df['HostName'].apply(_clean_str)
            df['_host_norm'] = df['_host'].apply(lambda h: normalize_hostname(h) if h else "")
            df['_key'] = df.apply(
                lambda r: (r['_ip'] or "", r['_host_norm'] or (r['_host'].lower() if r['_host'] else "")),
                axis=1
            )

            status_rank = {'MATCHED': 2, 'NOT MATCHED': 1}
            type_rank = {'IP': 4, 'HostName': 3, 'Normalized': 2, 'Not Matched': 1, 'HOSTNAME': 3, 'NORMALIZED': 2, 'NONE': 1}
            df['_status_rank'] = df['Match Status'].astype(str).map(status_rank).fillna(0).astype(int)
            df['_type_rank'] = df['Match Type'].astype(str).map(type_rank).fillna(0).astype(int)

            df = df.sort_values(by=['_key', '_status_rank', '_type_rank'], ascending=[True, False, False])
            tool_data = df.drop_duplicates(subset=['_key'], keep='first')
        elif normalized_tool == 'CMDB_NOT_INTEGRATED_SIEM':
            tool_data = _compute_cmdb_not_integrated_validated_with_siem()
        elif normalized_tool == 'NETWRIX_VS_SERVERS_NI':
            tool_data = _compute_netwrix_validated_with_servers_apr26_not_integrated()
        elif normalized_tool == 'EDR_VS_SERVERS_NI':
            tool_data = _compute_edr_validated_with_servers_apr26_not_integrated()
        elif normalized_tool == 'NETWRIX_VS_EDR_WINDOWS':
            tool_data = _compute_netwrix_validated_with_edr_windows()
        else:
            tool_data = validation_results[validation_results['Security Tool'] == normalized_tool].copy()

        integrated_total = int((tool_data['Match Status'] == 'MATCHED').sum()) if len(tool_data) else 0
        not_integrated_total = int((tool_data['Match Status'] == 'NOT MATCHED').sum()) if len(tool_data) else 0

        summary_df = pd.DataFrame({
            'Status': ['Integrated', 'Not Integrated'],
            'Count': [integrated_total, not_integrated_total]
        })
        
        # Determine filter type based on data
        if len(export_df) > 0:
            match_statuses = export_df['Match Status'].unique()
            if len(match_statuses) == 1:
                if 'NOT MATCHED' in match_statuses:
                    filter_type = 'NotMatched'
                else:
                    filter_type = 'Matched'
            else:
                filter_type = 'All'
        else:
            filter_type = 'All'
        
        # Generate filename
        timestamp = pd.Timestamp.now().strftime("%Y%m%d_%H%M%S")
        filename = f"{normalized_tool}_{filter_type}_{timestamp}.xlsx"
        
        # Create Excel file in memory
        buffer = io.BytesIO()
        with pd.ExcelWriter(buffer, engine='openpyxl') as writer:
            export_df.to_excel(writer, index=False, sheet_name='Filtered Results')
            summary_df.to_excel(writer, index=False, sheet_name='Tool Summary')

            # Add a simple bar chart to Tool Summary sheet
            wb = writer.book
            ws = wb['Tool Summary']

            chart = BarChart()
            chart.type = "col"
            chart.grouping = "clustered"
            chart.title = f"Integrated vs Not Integrated ({normalized_tool})"
            chart.y_axis.title = "Asset Count"
            chart.x_axis.title = "Status"
            # Show numeric values on top of bars
            chart.dLbls = DataLabelList()
            chart.dLbls.showVal = True
            chart.dLbls.dLblPos = "outEnd"

            # Make chart look cleaner (size + spacing)
            chart.width = 18
            chart.height = 9
            chart.gapWidth = 120
            chart.overlap = 0
            chart.legend.position = "b"

            # Improve readability of the table area
            try:
                ws.column_dimensions["A"].width = 18
                ws.column_dimensions["B"].width = 14
            except Exception:
                pass

            data = Reference(ws, min_col=2, min_row=1, max_col=2, max_row=1 + len(summary_df))
            cats = Reference(ws, min_col=1, min_row=2, max_row=1 + len(summary_df))
            chart.add_data(data, titles_from_data=True)
            chart.set_categories(cats)

            ws.add_chart(chart, "E2")
        
        # Reset buffer position to beginning
        buffer.seek(0)
        
        # Return streaming response
        return StreamingResponse(
            io.BytesIO(buffer.read()),
            media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            headers={
                'Content-Disposition': f'attachment; filename="{filename}"'
            }
        )
            
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to export data: {str(e)}")


if __name__ == "__main__":
    import uvicorn
    
    # Port Configuration
    # Reading port from environment variable to avoid hardcoding issues.
    # 
    # Why environment-based configuration is preferred:
    # - Hardcoding ports can cause conflicts on Windows when:
    #   * Multiple instances of the application are running
    #   * Other services are using the same port
    #   * Port is already bound by a previous process that didn't release it
    #   * Windows firewall or security software blocks the port
    # - Environment variables allow:
    #   * Different ports for dev/staging/production without code changes
    #   * Easy port changes without modifying source code
    #   * Better compatibility across different Windows environments
    #   * Avoids "Address already in use" errors
    #
    # Default to 8081 if APP_PORT is not set
    app_port = int(os.getenv("APP_PORT", "8081"))
    app_host = "0.0.0.0"
    
    # Log startup information for debugging and verification
    print("=" * 60)
    print("SIEM Asset Validation API - Starting Server")
    print("=" * 60)
    print(f"Host: {app_host}")
    print(f"Port: {app_port}")
    print(f"Environment: APP_PORT={'set' if os.getenv('APP_PORT') else 'not set (using default)'}")
    print("=" * 60)
    
    uvicorn.run(app, host=app_host, port=app_port)
    
