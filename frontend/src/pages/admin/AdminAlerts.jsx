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
        <div className="space-y-6">
            <div className="flex justify-between items-center">
                <h1 className="text-2xl font-bold">System Alerts</h1>
                <button onClick={fetchAlerts} className="px-4 py-2 bg-blue-600 rounded hover:bg-blue-700 text-sm">Refresh</button>
            </div>

            <div className="bg-gray-800 rounded-lg shadow overflow-hidden border border-gray-700">
                <div className="overflow-x-auto">
                    <table className="w-full text-left">
                        <thead className="bg-gray-700 text-gray-300">
                            <tr>
                                <th className="p-3">Time</th>
                                <th className="p-3">Type</th>
                                <th className="p-3">Severity</th>
                                <th className="p-3">Source IP</th>
                                <th className="p-3">Target IP</th>
                                <th className="p-3">Threat Score</th>
                                <th className="p-3">Message</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-gray-700">
                            {loading ? (
                                <tr><td colSpan="7" className="p-4 text-center text-gray-400">Loading...</td></tr>
                            ) : alerts.length === 0 ? (
                                <tr><td colSpan="7" className="p-4 text-center text-gray-400">No alerts found</td></tr>
                            ) : (
                                alerts.map(alert => (
                                    <tr key={alert.id} className="hover:bg-gray-750">
                                        <td className="p-3 text-sm text-gray-400">{new Date(alert.created_at).toLocaleString()}</td>
                                        <td className="p-3">
                                            <span className="px-2 py-0.5 rounded text-xs font-bold bg-gray-700 text-blue-300">{alert.alert_type}</span>
                                        </td>
                                        <td className="p-3">
                                            <span className={`px-2 py-0.5 rounded text-xs font-bold ${alert.severity === 'HIGH' ? 'bg-red-900 text-red-300' :
                                                    alert.severity === 'MEDIUM' ? 'bg-amber-900 text-amber-300' :
                                                        'bg-green-900 text-green-300'
                                                }`}>
                                                {alert.severity}
                                            </span>
                                        </td>
                                        <td className="p-3 text-sm font-mono">{alert.src_ip}</td>
                                        <td className="p-3 text-sm font-mono">{alert.dst_ip}</td>
                                        <td className="p-3 text-sm">{alert.threat_score}</td>
                                        <td className="p-3 text-sm text-gray-300 max-w-md truncate">{alert.message}</td>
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
