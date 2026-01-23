import { useState, useEffect } from 'react';
import axios from 'axios';
import { Play, Square, Activity, AlertOctagon, ShieldAlert } from 'lucide-react';

export default function AdminDashboard() {
    const [monitorStatus, setMonitorStatus] = useState({
        monitoring: false,
        mode: 'simulation',
        current_state: 'NORMAL'
    });
    const [quickStats, setQuickStats] = useState({
        total: 0,
        high: 0,
        ddos: 0
    });

    const [simulationFile, setSimulationFile] = useState('pcaps/synflood.pcap');
    const [liveInterface, setLiveInterface] = useState('Wi-Fi');
    const [selectedMode, setSelectedMode] = useState('simulation');

    useEffect(() => {
        fetchStatus();
        fetchStats();
        const interval = setInterval(() => {
            fetchStatus();
            fetchStats();
        }, 5000);
        return () => clearInterval(interval);
    }, []);

    const fetchStatus = async () => {
        try {
            const res = await axios.get('/api/admin/monitor/status');
            if (res.data.success) {
                setMonitorStatus(res.data.data);
                if (res.data.data.mode) {
                    setSelectedMode(res.data.data.mode);
                }
            }
        } catch (err) {
            console.error(err);
        }
    };

    const fetchStats = async () => {
        try {
            const res = await axios.get('/api/admin/alerts?limit=1000');
            if (res.data.success) {
                const alerts = res.data.data;
                const total = alerts.length;
                const high = alerts.filter(a => a.severity === 'HIGH').length;
                const ddos = alerts.filter(a => a.alert_type === 'DDOS').length;
                setQuickStats({ total, high, ddos });
            }
        } catch (err) {
            console.error(err);
        }
    };

    const handleStart = async () => {
        const payload = {
            mode: selectedMode,
            interface: selectedMode === 'live' ? liveInterface : undefined,
            pcap_file: selectedMode === 'simulation' ? simulationFile : undefined
        };

        try {
            const res = await axios.post('/api/monitor/start', payload);
            if (res.data.success) {
                alert('Monitoring started: ' + res.data.message);
                fetchStatus();
            } else {
                alert('Error: ' + res.data.error);
            }
        } catch (err) {
            alert('Failed to start: ' + err.message);
        }
    };

    const handleStop = async () => {
        if (!confirm('Stop monitoring?')) return;
        try {
            const res = await axios.post('/api/monitor/stop');
            if (res.data.success) {
                alert('Monitoring stopped');
                fetchStatus();
            }
        } catch (err) {
            alert('Error stopping: ' + err.message);
        }
    };

    return (
        <div className="space-y-6">
            <h1 className="text-2xl font-bold">Admin Overview</h1>

            {/* Control Panel */}
            <div className="bg-gray-800 p-6 rounded-lg border border-gray-700 shadow">
                <h2 className="text-xl mb-4 font-semibold text-blue-400">Monitor Control</h2>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                    {/* Status Display */}
                    <div className="space-y-4">
                        <div className="flex items-center space-x-2">
                            <span className="text-gray-400">Status:</span>
                            <span className={`px-2 py-1 rounded text-sm font-bold ${monitorStatus.monitoring ? 'bg-green-900 text-green-300' : 'bg-red-900 text-red-300'}`}>
                                {monitorStatus.monitoring ? 'ACTIVE' : 'STOPPED'}
                            </span>
                        </div>
                        <div>
                            <span className="text-gray-400">Current Mode:</span>
                            <span className="ml-2 font-mono text-white">{monitorStatus.mode.toUpperCase()}</span>
                        </div>
                    </div>

                    {/* Controls */}
                    <div className="space-y-4">
                        <div className="flex space-x-4 mb-4">
                            <label className="flex items-center space-x-2 cursor-pointer">
                                <input type="radio" name="mode" value="simulation" checked={selectedMode === 'simulation'} onChange={(e) => setSelectedMode(e.target.value)} className="form-radio text-blue-500" />
                                <span>Simulation</span>
                            </label>
                            <label className="flex items-center space-x-2 cursor-pointer">
                                <input type="radio" name="mode" value="live" checked={selectedMode === 'live'} onChange={(e) => setSelectedMode(e.target.value)} className="form-radio text-green-500" />
                                <span>Live Mode</span>
                            </label>
                        </div>

                        {selectedMode === 'simulation' ? (
                            <input
                                type="text"
                                value={simulationFile}
                                onChange={(e) => setSimulationFile(e.target.value)}
                                placeholder="Path to PCAP (e.g., pcaps/synflood.pcap)"
                                className="w-full p-2 bg-gray-700 rounded border border-gray-600 focus:border-blue-500 outline-none"
                            />
                        ) : (
                            <input
                                type="text"
                                value={liveInterface}
                                onChange={(e) => setLiveInterface(e.target.value)}
                                placeholder="Network Interface (e.g., eth0, Wi-Fi)"
                                className="w-full p-2 bg-gray-700 rounded border border-gray-600 focus:border-green-500 outline-none"
                            />
                        )}

                        <div className="flex space-x-2 pt-2">
                            <button onClick={handleStart} disabled={monitorStatus.monitoring} className="flex-1 bg-blue-600 hover:bg-blue-700 disabled:opacity-50 text-white py-2 rounded flex items-center justify-center space-x-2">
                                <Play size={18} /> <span>Start Monitoring</span>
                            </button>
                            <button onClick={handleStop} disabled={!monitorStatus.monitoring} className="flex-1 bg-red-600 hover:bg-red-700 disabled:opacity-50 text-white py-2 rounded flex items-center justify-center space-x-2">
                                <Square size={18} /> <span>Stop Monitoring</span>
                            </button>
                        </div>
                    </div>
                </div>
            </div>

            {/* Quick Stats */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
                <div className="bg-gray-800 p-4 rounded-lg flex items-center space-x-4 border-l-4 border-blue-500">
                    <div className="p-3 bg-blue-900/50 rounded-full"><Activity className="text-blue-400" /></div>
                    <div>
                        <p className="text-gray-400 text-sm">Total Alerts</p>
                        <p className="text-2xl font-bold">{quickStats.total}</p>
                    </div>
                </div>
                <div className="bg-gray-800 p-4 rounded-lg flex items-center space-x-4 border-l-4 border-red-500">
                    <div className="p-3 bg-red-900/50 rounded-full"><AlertOctagon className="text-red-400" /></div>
                    <div>
                        <p className="text-gray-400 text-sm">High Severity</p>
                        <p className="text-2xl font-bold">{quickStats.high}</p>
                    </div>
                </div>
                <div className="bg-gray-800 p-4 rounded-lg flex items-center space-x-4 border-l-4 border-purple-500">
                    <div className="p-3 bg-purple-900/50 rounded-full"><ShieldAlert className="text-purple-400" /></div>
                    <div>
                        <p className="text-gray-400 text-sm">DDoS Events</p>
                        <p className="text-2xl font-bold">{quickStats.ddos}</p>
                    </div>
                </div>
            </div>
        </div>
    );
}
