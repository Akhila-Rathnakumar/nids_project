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

    if (loading) return <div className="p-6 text-gray-400">Loading settings...</div>;

    return (
        <div className="max-w-4xl mx-auto space-y-8">
            <h1 className="text-3xl font-black text-white text-glow">System Configuration</h1>

            <form onSubmit={handleSave} className="glass-panel p-8 space-y-8">

                <div className="space-y-6">
                    <h3 className="text-lg font-bold text-blue-400 border-b border-white/10 pb-3 flex items-center">
                        <span className="w-2 h-2 bg-blue-500 rounded-full mr-3"></span>
                        Detection Thresholds
                    </h3>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        <InputGroup label="Threat Threshold (0.0 - 1.0)" name="threat_threshold" value={settings.threat_threshold} onChange={handleChange} />
                        <InputGroup label="DDoS Threshold (0.0 - 1.0)" name="ddos_threshold" value={settings.ddos_threshold} onChange={handleChange} />
                        <InputGroup label="Alert Cooldown (seconds)" name="alert_cooldown" value={settings.alert_cooldown} onChange={handleChange} />
                    </div>
                </div>

                <div className="space-y-6">
                    <h3 className="text-lg font-bold text-blue-400 border-b border-white/10 pb-3 flex items-center">
                        <span className="w-2 h-2 bg-purple-500 rounded-full mr-3"></span>
                        Email Notifications
                    </h3>
                    <div className="flex items-center space-x-3 mb-4 p-4 bg-white/5 rounded-xl border border-white/5">
                        <input 
                            type="checkbox" 
                            id="ENABLE_EMAIL_ALERTS" 
                            name="ENABLE_EMAIL_ALERTS" 
                            checked={settings.ENABLE_EMAIL_ALERTS === 'true'} 
                            onChange={(e) => setSettings({ ...settings, ENABLE_EMAIL_ALERTS: e.target.checked ? 'true' : 'false' })} 
                            className="w-5 h-5 rounded bg-black/20 border-white/20 text-blue-600 focus:ring-blue-500" 
                        />
                        <label htmlFor="ENABLE_EMAIL_ALERTS" className="font-medium text-white/80">Enable Real-Time Email Alerts</label>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                        <InputGroup label="SMTP Host" name="email_smtp_host" value={settings.email_smtp_host} onChange={handleChange} />
                        <InputGroup label="SMTP Port" name="email_smtp_port" value={settings.email_smtp_port} onChange={handleChange} />
                        <InputGroup label="SMTP Username" name="email_smtp_user" value={settings.email_smtp_user} onChange={handleChange} />
                        <InputGroup label="SMTP Password" name="email_smtp_password" type="password" value={settings.email_smtp_password} onChange={handleChange} />
                        <InputGroup label="Admin Email" name="email_admin" value={settings.email_admin} onChange={handleChange} className="md:col-span-2" />
                    </div>
                </div>

                <div className="pt-6 border-t border-white/10 flex justify-end">
                    <button type="submit" className="bg-gradient-to-r from-blue-600 to-blue-500 hover:from-blue-500 hover:to-blue-400 text-white px-8 py-3 rounded-xl flex items-center space-x-2 font-bold shadow-lg hover:shadow-blue-500/20 transition-all hover:-translate-y-0.5">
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
            <label className="block text-sm text-gray-400 mb-2 font-medium">{label}</label>
            <input
                type={type}
                name={name}
                value={value || ''}
                onChange={onChange}
                className="w-full p-4 bg-black/20 rounded-xl border border-white/10 focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none text-white transition-all hover:bg-black/30 placeholder-gray-500"
            />
        </div>
    );
}
