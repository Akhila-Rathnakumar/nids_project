/**
 * Admin Panel JavaScript
 */

document.addEventListener('DOMContentLoaded', function() {
    loadMonitorStatus();
    loadQuickStats();
    
    // Set up button handlers
    document.getElementById('startMonitorBtn').addEventListener('click', startMonitoring);
    document.getElementById('stopMonitorBtn').addEventListener('click', stopMonitoring);
    
    // Set up mode selection
    const modeRadios = document.getElementsByName('monitorMode');
    const simOptions = document.getElementById('simulationOptions');
    const liveOptions = document.getElementById('liveOptions');
    
    for (const radio of modeRadios) {
        radio.addEventListener('change', function() {
            if (this.value === 'simulation') {
                simOptions.style.display = 'block';
                liveOptions.style.display = 'none';
            } else {
                simOptions.style.display = 'none';
                liveOptions.style.display = 'block';
            }
        });
    }
    
    // Auto-refresh every 5 seconds
    setInterval(() => {
        loadMonitorStatus();
        loadQuickStats();
    }, 5000);
});

/**
 * Load monitoring status
 */
async function loadMonitorStatus() {
    try {
        const response = await fetch('/api/admin/monitor/status');
        const data = await response.json();
        
        if (data.success) {
            const status = data.data.monitoring ? 'Active' : 'Stopped';
            const statusClass = data.data.monitoring ? 'success' : 'danger';
            
            document.getElementById('monitoringStatus').textContent = status;
            document.getElementById('monitoringStatus').className = `status-${statusClass}`;
            document.getElementById('detectionMode').textContent = data.data.mode.toUpperCase();
            document.getElementById('currentState').textContent = data.data.current_state;
        }
    } catch (error) {
        console.error('Error loading monitor status:', error);
    }
}

/**
 * Load quick statistics
 */
async function loadQuickStats() {
    try {
        const response = await fetch('/api/admin/alerts?limit=1000');
        const data = await response.json();
        
        if (data.success) {
            const alerts = data.data;
            const total = alerts.length;
            const high = alerts.filter(a => a.severity === 'HIGH').length;
            const ddos = alerts.filter(a => a.alert_type === 'DDOS').length;
            
            document.getElementById('totalAlerts').textContent = total;
            document.getElementById('highSeverityAlerts').textContent = high;
            document.getElementById('ddosAlerts').textContent = ddos;
        }
    } catch (error) {
        console.error('Error loading quick stats:', error);
    }
}

/**
 * Start monitoring
 */
async function startMonitoring() {
    // Get selected mode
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
        const interface = document.getElementById('networkInterface').value;
        if (interface) {
            data.interface = interface;
        } else {
            alert('Please enter a network interface name');
            return;
        }
    } else if (mode === 'simulation') {
        const pcap = document.getElementById('pcapFile').value;
        if (pcap) {
            data.pcap_file = pcap;
        } else {
            alert('Please enter a PCAP file path');
            return;
        }
    }
    
    try {
        const response = await fetch('/api/admin/monitor/start', {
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
        const response = await fetch('/api/admin/monitor/stop', {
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

