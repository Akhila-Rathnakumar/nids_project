import { useState, useEffect } from 'react';
import axios from 'axios';

export default function AdminAlerts() {
    const [alerts, setAlerts] = useState([]);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        fetchAlerts();
    }, []);

    const fetchAlerts = async () => {
        try {
            const res = await axios.get('/api/admin/alerts?limit=100');
            if (res.data.success) {
                setAlerts(res.data.data);
            }
        } catch (err) {
            console.error(err);
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="space-y-8">
            <div className="flex justify-between items-center">
                <h1 className="text-3xl font-black text-white text-glow">System Alerts</h1>
                <button onClick={fetchAlerts} className="px-6 py-2 bg-gradient-to-r from-blue-600 to-blue-500 hover:from-blue-500 hover:to-blue-400 rounded-xl text-sm font-bold shadow-lg hover:shadow-blue-500/20 transition-all">
                    Refresh
                </button>
            </div>

            <div className="glass-panel overflow-hidden">
                <div className="overflow-x-auto">
                    <table className="w-full text-left">
                        <thead className="bg-white/5 text-gray-300 border-b border-white/10">
                            <tr>
                                <th className="p-4 font-bold text-xs uppercase tracking-wider">Time</th>
                                <th className="p-4 font-bold text-xs uppercase tracking-wider">Type</th>
                                <th className="p-4 font-bold text-xs uppercase tracking-wider">Severity</th>
                                <th className="p-4 font-bold text-xs uppercase tracking-wider">Source IP</th>
                                <th className="p-4 font-bold text-xs uppercase tracking-wider">Target IP</th>
                                <th className="p-4 font-bold text-xs uppercase tracking-wider">Threat Score</th>
                                <th className="p-4 font-bold text-xs uppercase tracking-wider">Message</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-white/5">
                            {loading ? (
                                <tr><td colSpan="7" className="p-6 text-center text-gray-400">Loading...</td></tr>
                            ) : alerts.length === 0 ? (
                                <tr><td colSpan="7" className="p-6 text-center text-gray-400">No alerts found</td></tr>
                            ) : (
                                alerts.map(alert => (
                                    <tr key={alert.id} className="hover:bg-white/5 transition-colors">
                                        <td className="p-4 text-sm text-gray-400">{new Date(alert.created_at).toLocaleString()}</td>
                                        <td className="p-4">
                                            <span className="px-3 py-1 rounded-full text-xs font-bold bg-blue-500/20 text-blue-300 border border-blue-500/30">{alert.alert_type}</span>
                                        </td>
                                        <td className="p-4">
                                            <span className={`px-3 py-1 rounded-full text-xs font-bold ${alert.severity === 'HIGH' ? 'bg-red-500/20 text-red-300 border border-red-500/30' :
                                                alert.severity === 'MEDIUM' ? 'bg-amber-500/20 text-amber-300 border border-amber-500/30' :
                                                    'bg-green-500/20 text-green-300 border border-green-500/30'
                                                }`}>
                                                {alert.severity}
                                            </span>
                                        </td>
                                        <td className="p-4 text-sm font-mono text-gray-300">{alert.src_ip}</td>
                                        <td className="p-4 text-sm font-mono text-gray-300">{alert.dst_ip}</td>
                                        <td className="p-4 text-sm text-white font-bold">{alert.threat_score}</td>
                                        <td className="p-4 text-sm text-gray-300 max-w-md truncate">{alert.message}</td>
                                    </tr>
                                ))
                            )}
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    );
}
