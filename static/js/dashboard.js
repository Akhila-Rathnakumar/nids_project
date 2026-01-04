/**
 * Dashboard JavaScript
 * Real-time updates and Chart.js integration
 */

// Chart instances
let trafficChart = null;
let threatChart = null;
let protocolChart = null;
let attackChart = null;

// Update interval (3 seconds)
const UPDATE_INTERVAL = 3000;

// Initialize on page load
document.addEventListener('DOMContentLoaded', function() {
    initializeCharts();
    initializeMonitorControls();
    startAutoUpdate();
});

/**
 * Initialize all charts
 */
function initializeCharts() {
    // Traffic Chart
    const trafficCtx = document.getElementById('trafficChart').getContext('2d');
    trafficChart = new Chart(trafficCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Packets',
                data: [],
                borderColor: '#2563eb',
                backgroundColor: 'rgba(37, 99, 235, 0.1)',
                tension: 0.4
            }, {
                label: 'Bytes',
                data: [],
                borderColor: '#10b981',
                backgroundColor: 'rgba(16, 185, 129, 0.1)',
                tension: 0.4,
                yAxisID: 'y1'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            scales: {
                y: {
                    beginAtZero: true,
                    title: { display: true, text: 'Packets' }
                },
                y1: {
                    type: 'linear',
                    display: true,
                    position: 'right',
                    title: { display: true, text: 'Bytes' },
                    grid: { drawOnChartArea: false }
                }
            }
        }
    });
    
    // Threat Probability Chart
    const threatCtx = document.getElementById('threatChart').getContext('2d');
    threatChart = new Chart(threatCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [{
                label: 'Threat Probability',
                data: [],
                borderColor: '#f59e0b',
                backgroundColor: 'rgba(245, 158, 11, 0.1)',
                fill: true,
                tension: 0.4
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            scales: {
                y: {
                    beginAtZero: true,
                    max: 1.0,
                    title: { display: true, text: 'Probability' }
                }
            }
        }
    });
    
    // Protocol Distribution Chart
    const protocolCtx = document.getElementById('protocolChart').getContext('2d');
    protocolChart = new Chart(protocolCtx, {
        type: 'doughnut',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: [
                    '#2563eb',
                    '#10b981',
                    '#f59e0b',
                    '#ef4444'
                ]
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true
        }
    });
    
    // Attack Event Timeline Chart
    const attackCtx = document.getElementById('attackChart').getContext('2d');
    attackChart = new Chart(attackCtx, {
        type: 'bar',
        data: {
            labels: [],
            datasets: [{
                label: 'DDoS',
                data: [],
                backgroundColor: '#ef4444'
            }, {
                label: 'Threat',
                data: [],
                backgroundColor: '#f59e0b'
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: true,
            scales: {
                y: {
                    beginAtZero: true,
                    title: { display: true, text: 'Events' }
                }
            }
        }
    });
}

/**
 * Start auto-update loop
 */
function startAutoUpdate() {
    updateDashboard();
    setInterval(updateDashboard, UPDATE_INTERVAL);
}

/**
 * Update dashboard with latest data
 */
async function updateDashboard() {
    try {
        // Update stats
        const statsResponse = await fetch('/api/dashboard/stats');
        const statsData = await statsResponse.json();
        
        if (statsData.success) {
            updateStatusCards(statsData.data);
            updateStatusIndicator(statsData.data.network_status);
        }
        
        // Update traffic chart
        const trafficResponse = await fetch('/api/dashboard/traffic?minutes=30');
        const trafficData = await trafficResponse.json();
        
        if (trafficData.success && trafficData.data) {
            updateTrafficChart(trafficData.data);
            // Also update threat chart with same data
            if (trafficData.data.threat_probability && trafficData.data.threat_probability.length > 0) {
                updateThreatChart(trafficData.data);
            }
        }
        
        // Update attack timeline
        const alertsResponse = await fetch('/api/dashboard/alerts?minutes=30');
        const alertsData = await alertsResponse.json();
        
        if (alertsData.success) {
            updateAttackChart(alertsData.data);
        }
        
        // Update event log
        const eventsResponse = await fetch('/api/dashboard/events');
        const eventsData = await eventsResponse.json();
        
        if (eventsData.success) {
            updateEventLog(eventsData.data);
        }
        
    } catch (error) {
        console.error('Dashboard update error:', error);
    }
}

/**
 * Update status cards
 */
function updateStatusCards(data) {
    document.getElementById('networkStatus').textContent = data.network_status;
    document.getElementById('activeFlows').textContent = data.active_flows || 0;
    
    // FIX: Parse float before calling toFixed
    const threatScore = parseFloat(data.threat_score || 0);
    const ddosRisk = parseFloat(data.ddos_risk || 0);

    document.getElementById('threatScore').textContent = threatScore.toFixed(3);
    document.getElementById('ddosRisk').textContent = ddosRisk.toFixed(3);
    
    // Update network status label
    const statusLabel = document.getElementById('networkStatusLabel');
    if (data.network_status === 'NORMAL') {
        statusLabel.textContent = 'System Operational';
    } else if (data.network_status === 'THREAT') {
        statusLabel.textContent = 'Threat Detected';
    } else if (data.network_status === 'DDOS') {
        statusLabel.textContent = 'DDoS Attack Active';
    }
}

/**
 * Update status indicator
 */
function updateStatusIndicator(status) {
    const statusDot = document.getElementById('statusDot');
    const statusText = document.getElementById('statusText');
    
    if (statusDot) {
        statusDot.className = 'status-dot';
        if (status === 'NORMAL') {
            statusDot.classList.add('normal');
            if (statusText) statusText.textContent = 'Normal';
        } else if (status === 'THREAT') {
            statusDot.classList.add('threat');
            if (statusText) statusText.textContent = 'Threat Detected';
        } else if (status === 'DDOS') {
            statusDot.classList.add('ddos');
            if (statusText) statusText.textContent = 'DDoS Attack';
        }
    }
}

/**
 * Update traffic chart
 */
function updateTrafficChart(data) {
    if (!data || !data.timestamps || data.timestamps.length === 0) {
        trafficChart.data.labels = ['No data'];
        trafficChart.data.datasets[0].data = [0];
        trafficChart.data.datasets[1].data = [0];
        trafficChart.update('none');
        return;
    }
    
    // Limit to last 30 data points
    const limit = 30;
    const startIdx = Math.max(0, data.timestamps.length - limit);
    
    trafficChart.data.labels = data.timestamps.slice(startIdx);
    trafficChart.data.datasets[0].data = data.packets.slice(startIdx);
    trafficChart.data.datasets[1].data = data.bytes.slice(startIdx);
    trafficChart.update('none');
}

/**
 * Update threat probability chart
 */
function updateThreatChart(data) {
    if (!data || !data.threat_probability || data.threat_probability.length === 0) {
        if (data && data.timestamps && data.timestamps.length > 0) {
            threatChart.data.labels = data.timestamps;
            threatChart.data.datasets[0].data = new Array(data.timestamps.length).fill(0);
        } else {
            threatChart.data.labels = ['No data'];
            threatChart.data.datasets[0].data = [0];
        }
        threatChart.update('none');
        return;
    }
    
    const limit = 30;
    const startIdx = Math.max(0, data.timestamps.length - limit);
    
    threatChart.data.labels = data.timestamps.slice(startIdx);
    threatChart.data.datasets[0].data = data.threat_probability.slice(startIdx);
    threatChart.update('none');
}

/**
 * Update protocol distribution chart
 */
function updateProtocolChart(protocolDist) {
    if (!protocolDist || Object.keys(protocolDist).length === 0) {
        protocolChart.data.labels = ['No data'];
        protocolChart.data.datasets[0].data = [1];
        protocolChart.update('none');
        return;
    }
    
    // Handle stringified JSON from DB if necessary
    let dist = protocolDist;
    if (typeof protocolDist === 'string') {
        try { dist = JSON.parse(protocolDist); } catch(e) {}
    }

    const labels = Object.keys(dist);
    const values = Object.values(dist);
    
    protocolChart.data.labels = labels;
    protocolChart.data.datasets[0].data = values;
    protocolChart.update('none');
}

/**
 * Update attack timeline chart
 */
function updateAttackChart(alerts) {
    if (!alerts || alerts.length === 0) {
        attackChart.data.labels = [];
        attackChart.data.datasets[0].data = [];
        attackChart.data.datasets[1].data = [];
        attackChart.update('none');
        return;
    }
    
    const grouped = {};
    alerts.forEach(alert => {
        // Handle ISO timestamps or simple time strings
        let ts = alert.created_at || alert.timestamp;
        if (ts) {
            try { ts = new Date(ts).toLocaleTimeString(); } catch(e) { ts = ts; }
        } else {
            ts = "Unknown";
        }

        if (!grouped[ts]) {
            grouped[ts] = { DDOS: 0, THREAT: 0 };
        }
        
        // Support both alert_type and type properties
        const type = alert.alert_type || alert.type || 'THREAT';
        if (grouped[ts][type] !== undefined) {
             grouped[ts][type]++;
        }
    });
    
    const labels = Object.keys(grouped).sort();
    const ddosData = labels.map(ts => grouped[ts].DDOS);
    const threatData = labels.map(ts => grouped[ts].THREAT);
    
    attackChart.data.labels = labels;
    attackChart.data.datasets[0].data = ddosData;
    attackChart.data.datasets[1].data = threatData;
    attackChart.update('none');
}

/**
 * Update event log
 */
function updateEventLog(events) {
    const eventLog = document.getElementById('eventLog');
    
    if (!events || events.length === 0) {
        eventLog.innerHTML = '<div class="event-log-entry">No events yet...</div>';
        return;
    }
    
    const reversed = [...events].reverse();
    
    eventLog.innerHTML = reversed.map(event => {
        const severityClass = (event.severity || 'LOW').toLowerCase();
        return `
            <div class="event-log-entry">
                <span class="timestamp">${event.timestamp}</span>
                <span class="severity ${severityClass}">${event.severity || 'INFO'}</span>
                <span class="details">${event.message || event.details}</span>
            </div>
        `;
    }).join('');
}

// Override updateDashboard to also update protocol chart
document.addEventListener('DOMContentLoaded', function() {
    const originalUpdate = updateDashboard;
    updateDashboard = async function() {
        await originalUpdate();
        try {
            const statsResponse = await fetch('/api/dashboard/stats');
            const statsData = await statsResponse.json();
            if (statsData.success && statsData.data.protocol_distribution) {
                updateProtocolChart(statsData.data.protocol_distribution);
            }
        } catch (error) {
            console.error('Protocol chart update error:', error);
        }
    };
});

/**
 * Initialize monitoring controls
 */
function initializeMonitorControls() {
    const startBtn = document.getElementById('startMonitorBtn');
    const stopBtn = document.getElementById('stopMonitorBtn');
    
    if (startBtn) startBtn.addEventListener('click', startMonitoring);
    if (stopBtn) stopBtn.addEventListener('click', stopMonitoring);
    
    const modeRadios = document.getElementsByName('monitorMode');
    const simOptions = document.getElementById('simulationOptions');
    const liveOptions = document.getElementById('liveOptions');
    
    if (modeRadios.length > 0) {
        for (const radio of modeRadios) {
            radio.addEventListener('change', function() {
                if (this.value === 'simulation') {
                    if (simOptions) simOptions.style.display = 'block';
                    if (liveOptions) liveOptions.style.display = 'none';
                } else {
                    if (simOptions) simOptions.style.display = 'none';
                    if (liveOptions) liveOptions.style.display = 'block';
                }
            });
        }
    }
    
    loadMonitorStatus();
    setInterval(loadMonitorStatus, 5000);
}

/**
 * Load monitoring status
 */
async function loadMonitorStatus() {
    try {
        const response = await fetch('/api/monitor/status');
        const data = await response.json();
        
        if (data.success) {
            const statusText = document.getElementById('statusText');
            if (statusText && data.data) {
                const status = data.data.monitoring ? 'Monitoring Active' : 'Monitoring Stopped';
                const mode = data.data.mode ? ` (${data.data.mode.toUpperCase()})` : '';
                statusText.textContent = status + mode;
            }
        }
    } catch (error) {
        console.error('Error loading monitor status:', error);
    }
}

/**
 * Start monitoring
 */
async function startMonitoring() {
    const modeRadios = document.getElementsByName('monitorMode');
    let mode = 'simulation';
    for (const radio of modeRadios) {
        if (radio.checked) {
            mode = radio.value;
            break;
        }
    }
    
    const data = { mode: mode };
    
    if (mode === 'live') {
        const interfaceInput = document.getElementById('networkInterface');
        if (interfaceInput && interfaceInput.value) {
            data.interface = interfaceInput.value;
        } else {
            alert('Please enter a network interface name');
            return;
        }
    } else if (mode === 'simulation') {
        const pcapInput = document.getElementById('pcapFile');
        if (pcapInput && pcapInput.value) {
            data.pcap_file = pcapInput.value;
        } else {
            alert('Please enter a PCAP file path');
            return;
        }
    }
    
    try {
        const response = await fetch('/api/monitor/start', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(data)
        });
        
        const result = await response.json();
        if (result.success) {
            alert('Monitoring started: ' + result.message);
            loadMonitorStatus();
        } else {
            alert('Error: ' + result.error);
        }
    } catch (error) {
        alert('Error starting monitoring: ' + error.message);
    }
}

/**
 * Stop monitoring
 */
async function stopMonitoring() {
    if (!confirm('Stop monitoring?')) return;
    
    try {
        const response = await fetch('/api/monitor/stop', {
            method: 'POST'
        });
        
        const result = await response.json();
        if (result.success) {
            alert('Monitoring stopped');
            loadMonitorStatus();
        } else {
            alert('Error: ' + result.error);
        }
    } catch (error) {
        alert('Error stopping monitoring: ' + error.message);
    }
}