/**
 * Admin Settings JavaScript
 */

document.addEventListener('DOMContentLoaded', function() {
    const form = document.getElementById('settingsForm');
    form.addEventListener('submit', saveSettings);
    
    document.getElementById('resetSettingsBtn').addEventListener('click', resetSettings);
});

/**
 * Save settings
 */
async function saveSettings(e) {
    e.preventDefault();
    
    const formData = new FormData(e.target);
    const settings = {};
    
    for (const [key, value] of formData.entries()) {
        settings[key] = value;
    }
    
    try {
        const response = await fetch('/api/admin/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(settings)
        });
        
        const data = await response.json();
        
        if (data.success) {
            alert('Settings saved successfully!');
        } else {
            alert('Error saving settings: ' + data.error);
        }
    } catch (error) {
        alert('Error saving settings: ' + error.message);
    }
}

/**
 * Reset settings to defaults
 */
async function resetSettings() {
    if (!confirm('Reset all settings to defaults?')) return;
    
    const defaults = {
        detection_mode: 'simulation',
        email_enabled: 'true',
        email_smtp_host: 'smtp.gmail.com',
        email_smtp_port: '587',
        email_smtp_user: '',
        email_smtp_password: '',
        email_admin: 'admin@nids.local',
        threat_threshold: '0.7',
        ddos_threshold: '0.5',
        alert_cooldown: '60'
    };
    
    try {
        const response = await fetch('/api/admin/settings', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(defaults)
        });
        
        const data = await response.json();
        
        if (data.success) {
            alert('Settings reset to defaults!');
            location.reload();
        } else {
            alert('Error resetting settings: ' + data.error);
        }
    } catch (error) {
        alert('Error resetting settings: ' + error.message);
    }
}

