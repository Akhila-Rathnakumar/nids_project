import { useState, useEffect } from 'react';
import axios from 'axios';
import { Save } from 'lucide-react';

export default function AdminSettings() {
    const [settings, setSettings] = useState({});
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        fetchSettings();
    }, []);

    const fetchSettings = async () => {
        try {
            const res = await axios.get('/api/admin/settings');
            if (res.data.success) {
                setSettings(res.data.data);
            }
        } catch (err) {
            console.error(err);
        } finally {
            setLoading(false);
        }
    };

    const handleChange = (e) => {
        setSettings({
            ...settings,
            [e.target.name]: e.target.value
        });
    };

    const handleSave = async (e) => {
        e.preventDefault();
        try {
            const res = await axios.post('/api/admin/settings', settings);
            if (res.data.success) {
                alert('Settings saved successfully');
            } else {
                alert('Error: ' + res.data.error);
            }
        } catch (err) {
            alert('Error saving settings: ' + err.message);
        }
    };

    if (loading) return <div className="p-6">Loading settings...</div>;

    return (
        <div className="max-w-4xl mx-auto space-y-6">
            <h1 className="text-2xl font-bold">System Configuration</h1>

            <form onSubmit={handleSave} className="bg-gray-800 p-6 rounded-lg border border-gray-700 shadow space-y-6">

                <div className="space-y-4">
                    <h3 className="text-lg font-semibold text-blue-400 border-b border-gray-700 pb-2">Detection Thresholds</h3>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <InputGroup label="Threat Threshold (0.0 - 1.0)" name="threat_threshold" value={settings.threat_threshold} onChange={handleChange} />
                        <InputGroup label="DDoS Threshold (0.0 - 1.0)" name="ddos_threshold" value={settings.ddos_threshold} onChange={handleChange} />
                        <InputGroup label="Alert Cooldown (seconds)" name="alert_cooldown" value={settings.alert_cooldown} onChange={handleChange} />
                    </div>
                </div>

                <div className="space-y-4">
                    <h3 className="text-lg font-semibold text-blue-400 border-b border-gray-700 pb-2">Email Notifications</h3>
                    <div className="flex items-center space-x-2 mb-4">
                        <input type="checkbox" id="email_enabled" name="email_enabled" checked={settings.email_enabled === 'true'} onChange={(e) => setSettings({ ...settings, email_enabled: e.target.checked ? 'true' : 'false' })} className="rounded bg-gray-700 border-gray-600 text-blue-600" />
                        <label htmlFor="email_enabled">Enable Email Alerts</label>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <InputGroup label="SMTP Host" name="email_smtp_host" value={settings.email_smtp_host} onChange={handleChange} />
                        <InputGroup label="SMTP Port" name="email_smtp_port" value={settings.email_smtp_port} onChange={handleChange} />
                        <InputGroup label="SMTP Username" name="email_smtp_user" value={settings.email_smtp_user} onChange={handleChange} />
                        <InputGroup label="SMTP Password" name="email_smtp_password" type="password" value={settings.email_smtp_password} onChange={handleChange} />
                        <InputGroup label="Admin Email" name="email_admin" value={settings.email_admin} onChange={handleChange} className="md:col-span-2" />
                    </div>
                </div>

                <div className="pt-4 border-t border-gray-700 flex justify-end">
                    <button type="submit" className="bg-blue-600 hover:bg-blue-700 text-white px-6 py-2 rounded flex items-center space-x-2 font-medium">
                        <Save size={18} />
                        <span>Save Configuration</span>
                    </button>
                </div>
            </form>
        </div>
    );
}

function InputGroup({ label, name, value, onChange, type = "text", className = "" }) {
    return (
        <div className={className}>
            <label className="block text-sm text-gray-400 mb-1">{label}</label>
            <input
                type={type}
                name={name}
                value={value || ''}
                onChange={onChange}
                className="w-full p-2 bg-gray-700 rounded border border-gray-600 focus:border-blue-500 outline-none text-white"
            />
        </div>
    );
}
