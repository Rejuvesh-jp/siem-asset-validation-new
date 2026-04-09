# SIEM Asset Validation Dashboard

## Overview
Interactive HTML dashboard for visualizing SIEM asset validation results using Chart.js.

## Features
- **Summary Statistics**: Total assets, integrated count, not integrated count, and integration rate
- **Pie Charts**: Visual representation of Integrated vs Not Integrated assets for each security tool (PAM, EDR, Qualys)
- **Details Table**: Comprehensive table showing HostName, IP Address, Match Status, and Match Type
- **Tool Filtering**: Switch between PAM, EDR, and Qualys to view specific tool details

## Prerequisites
1. FastAPI server must be running (see `api.py`)
2. Modern web browser (Chrome, Firefox, Edge, Safari)

## Usage

### Step 1: Start the FastAPI Server
```bash
# Install dependencies (if not already installed)
pip install -r requirements.txt

# Start the API server
python api.py
# or
uvicorn api:app --reload
```

The API will be available at `http://localhost:8000`

### Step 2: Open the Dashboard
1. Open `dashboard.html` in your web browser
2. The dashboard will automatically fetch data from the API
3. Wait for data to load (you'll see a loading message)

## Dashboard Components

### Summary Statistics Cards
- **Total Assets**: Total number of assets across all tools
- **Integrated**: Total number of matched assets
- **Not Integrated**: Total number of unmatched assets
- **Integration Rate**: Percentage of integrated assets

### Pie Charts
Each security tool (PAM, EDR, Qualys) has its own pie chart showing:
- **Integrated** (green): Assets successfully matched with SIEM
- **Not Integrated** (red): Assets not matched with SIEM

Hover over the charts to see exact counts and percentages.

### Details Table
The table displays:
- **HostName**: Hostname from the security tool
- **IP Address**: IP address from the security tool
- **Match Status**: MATCHED (green badge) or NOT MATCHED (red badge)
- **Match Type**: 
  - **IP**: Matched by IP address
  - **HOSTNAME**: Matched by exact hostname
  - **NORMALIZED**: Matched by normalized hostname
  - **NONE**: No match found

Use the tool selector buttons (PAM, EDR, Qualys) to filter the table by security tool.

## Troubleshooting

### Dashboard shows "Failed to load data"
- Ensure the FastAPI server is running on `http://localhost:8000`
- Check browser console for CORS errors
- Verify the API endpoints are accessible by visiting `http://localhost:8000/summary` in your browser

### Charts not displaying
- Check browser console for JavaScript errors
- Ensure Chart.js CDN is accessible
- Try refreshing the page

### Data not updating
- Refresh the page to reload data from the API
- Restart the FastAPI server if data files have changed

## Customization

### Change API URL
Edit the `API_BASE_URL` constant in `dashboard.html`:
```javascript
const API_BASE_URL = 'http://localhost:8000';
```

### Modify Colors
Edit the CSS styles in the `<style>` section of `dashboard.html` to match your organization's color scheme.

## Browser Compatibility
- Chrome (recommended)
- Firefox
- Edge
- Safari

## Notes
- The dashboard fetches data on page load
- All data is loaded from the FastAPI endpoints
- No data is stored locally in the browser
