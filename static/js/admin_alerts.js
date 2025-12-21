/**
 * Admin Alerts JavaScript
 */

let currentFilters = {};

document.addEventListener('DOMContentLoaded', function() {
    loadAlerts();
    
    // Set up filter handlers
    document.getElementById('applyFiltersBtn').addEventListener('click', applyFilters);
    document.getElementById('exportAlertsBtn').addEventListener('click', exportAlerts);
});

/**
 * Apply filters and reload alerts
 */
function applyFilters() {
    currentFilters = {
        type: document.getElementById('filterType').value,
        severity: document.getElementById('filterSeverity').value,
        start_date: document.getElementById('filterStartDate').value,
        end_date: document.getElementById('filterEndDate').value
    };
    
    loadAlerts();
}

/**
 * Load alerts from API
 */
async function loadAlerts() {
    try {
        const params = new URLSearchParams();
        if (currentFilters.type) params.append('type', currentFilters.type);
        if (currentFilters.severity) params.append('severity', currentFilters.severity);
        if (currentFilters.start_date) params.append('start_date', currentFilters.start_date);
        if (currentFilters.end_date) params.append('end_date', currentFilters.end_date);
        params.append('limit', '100');
        
        const response = await fetch(`/api/admin/alerts?${params}`);
        const data = await response.json();
        
        if (data.success) {
            displayAlerts(data.data);
            document.getElementById('alertsCount').textContent = data.count;
        } else {
            console.error('Error loading alerts:', data.error);
        }
    } catch (error) {
        console.error('Error loading alerts:', error);
    }
}

/**
 * Display alerts in table
 */
function displayAlerts(alerts) {
    const tbody = document.getElementById('alertsTableBody');
    
    if (!alerts || alerts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="10">No alerts found</td></tr>';
        return;
    }
    
    tbody.innerHTML = alerts.map(alert => {
        const timestamp = new Date(alert.created_at).toLocaleString();
        return `
            <tr>
                <td>${alert.id}</td>
                <td>${timestamp}</td>
                <td><span class="severity-badge ${alert.alert_type}">${alert.alert_type}</span></td>
                <td><span class="severity-badge ${alert.severity}">${alert.severity}</span></td>
                <td>${alert.src_ip || '-'}</td>
                <td>${alert.dst_ip || '-'}</td>
                <td>${(alert.threat_score || 0).toFixed(3)}</td>
                <td>${(alert.ddos_score || 0).toFixed(3)}</td>
                <td>${alert.flow_count || '-'}</td>
                <td>${alert.protocol || '-'}</td>
            </tr>
        `;
    }).join('');
}

/**
 * Export alerts as CSV
 */
async function exportAlerts() {
    try {
        const params = new URLSearchParams();
        if (currentFilters.type) params.append('type', currentFilters.type);
        if (currentFilters.severity) params.append('severity', currentFilters.severity);
        if (currentFilters.start_date) params.append('start_date', currentFilters.start_date);
        if (currentFilters.end_date) params.append('end_date', currentFilters.end_date);
        
        const url = `/api/admin/alerts/export?${params}`;
        window.location.href = url;
    } catch (error) {
        alert('Error exporting alerts: ' + error.message);
    }
}

