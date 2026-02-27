import { useState, useEffect } from 'react';
import axios from 'axios';
import { Play, Square, Activity, AlertOctagon, ShieldAlert, Flame } from 'lucide-react';

export default function AdminDashboard() {
    const [monitorStatus, setMonitorStatus] = useState({
        monitoring: false,
        mode: 'simulation',
        current_state: 'NORMAL'
    });
    const [quickStats, setQuickStats] = useState({
        total: 0,
        critical: 0,
        high: 0,
        ddos: 0
    });

    const [simulationFile, setSimulationFile] = useState('pcaps/synflood.pcap');
    const [liveInterface, setLiveInterface] = useState('Wi-Fi');
    const [selectedMode, setSelectedMode] = useState('simulation');

    useEffect(() => {
        loadInitialSettings();
        const interval = setInterval(() => {
            refreshMonitorStatus();
            fetchStats();
        }, 2000);
        return () => clearInterval(interval);
    }, []);

    const loadInitialSettings = async () => {
        try {
            const res = await axios.get('/api/admin/monitor/status');
            if (res.data.success) {
                setMonitorStatus(res.data.data);
                if (res.data.data.mode) setSelectedMode(res.data.data.mode);
                // Ensure we don't overwrite if the user has already typed? 
                // Since this is initial, we just load from DB.
                if (res.data.data.pcap_file) setSimulationFile(res.data.data.pcap_file);
                if (res.data.data.interface) setLiveInterface(res.data.data.interface);
            }
        } catch (err) {
            console.error("Initial load failed:", err);
        }
        fetchStats();
    };

    const refreshMonitorStatus = async () => {
        try {
            const res = await axios.get('/api/admin/monitor/status');
            if (res.data.success) {
                // Only update the status display, NEVER the input fields
                setMonitorStatus(res.data.data);
            }
        } catch (err) {
            console.error("Status refresh failed:", err);
        }
    };

    const fetchStats = async () => {
        try {
            const res = await axios.get('/api/admin/alerts/counts');
            if (res.data.success) {
                const { total, critical, high, ddos } = res.data.data;
                setQuickStats({ total, critical: critical ?? 0, high: high ?? 0, ddos });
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
            // If already monitoring, stop first for a clean restart
            if (monitorStatus.monitoring) {
                await axios.post('/api/monitor/stop');
                // Brief wait for backend thread cleanup
                await new Promise(resolve => setTimeout(resolve, 500));
            }
            const res = await axios.post('/api/monitor/start', payload);
            if (res.data.success) {
                refreshMonitorStatus();
            } else {
                alert('Error: ' + res.data.error);
            }
        } catch (err) {
            alert('Failed to start: ' + err.message);
        }
    };

    const handleStop = async () => {
        try {
            const res = await axios.post('/api/monitor/stop');
            if (res.data.success) {
                refreshMonitorStatus();
            }
        } catch (err) {
            alert('Error stopping: ' + err.message);
        }
    };

    return (
        <div className="space-y-8">
            <h1 className="text-3xl font-black text-white text-glow">Admin Overview</h1>

            {/* Control Panel */}
            <div className="glass-panel p-8">
                <h2 className="text-xl mb-6 font-bold text-blue-400 flex items-center">
                    <Activity className="mr-2" /> Monitor Control
                </h2>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
                    {/* Status Display */}
                    <div className="space-y-6">
                        <div className="flex items-center space-x-4 bg-white/5 p-4 rounded-xl border border-white/5">
                            <span className="text-gray-400 font-medium">Status:</span>
                            <span className={`px-3 py-1 rounded-full text-sm font-bold flex items-center ${monitorStatus.monitoring ? 'bg-green-500/20 text-green-400 ring-1 ring-green-500/50' : 'bg-red-500/20 text-red-400 ring-1 ring-red-500/50'}`}>
                                <span className={`w-2 h-2 rounded-full mr-2 ${monitorStatus.monitoring ? 'bg-green-500 animate-pulse' : 'bg-red-500'}`}></span>
                                {monitorStatus.monitoring ? 'ACTIVE' : 'STOPPED'}
                            </span>
                        </div>
                        <div className="bg-white/5 p-4 rounded-xl border border-white/5">
                            <span className="text-gray-400 font-medium">Current Mode:</span>
                            <span className="ml-3 font-mono text-white bg-black/30 px-2 py-1 rounded border border-white/10">{monitorStatus.mode.toUpperCase()}</span>
                        </div>
                    </div>

                    {/* Controls */}
                    <div className="space-y-6">
                        <div className="flex space-x-6 mb-4">
                            <label className="flex items-center space-x-3 cursor-pointer group">
                                <div className={`w-5 h-5 rounded-full border-2 flex items-center justify-center ${selectedMode === 'simulation' ? 'border-blue-500' : 'border-gray-500'}`}>
                                    {selectedMode === 'simulation' && <div className="w-2.5 h-2.5 rounded-full bg-blue-500"></div>}
                                </div>
                                <input type="radio" name="mode" value="simulation" checked={selectedMode === 'simulation'} onChange={(e) => setSelectedMode(e.target.value)} className="hidden" />
                                <span className={`font-medium transition-colors ${selectedMode === 'simulation' ? 'text-white' : 'text-gray-400'}`}>Simulation</span>
                            </label>
                            <label className="flex items-center space-x-3 cursor-pointer group">
                                <div className={`w-5 h-5 rounded-full border-2 flex items-center justify-center ${selectedMode === 'live' ? 'border-green-500' : 'border-gray-500'}`}>
                                    {selectedMode === 'live' && <div className="w-2.5 h-2.5 rounded-full bg-green-500"></div>}
                                </div>
                                <input type="radio" name="mode" value="live" checked={selectedMode === 'live'} onChange={(e) => setSelectedMode(e.target.value)} className="hidden" />
                                <span className={`font-medium transition-colors ${selectedMode === 'live' ? 'text-white' : 'text-gray-400'}`}>Live Mode</span>
                            </label>
                        </div>

                        {selectedMode === 'simulation' ? (
                            <input
                                type="text"
                                value={simulationFile}
                                onChange={(e) => setSimulationFile(e.target.value)}
                                placeholder="Path to PCAP (e.g., pcaps/synflood.pcap)"
                                className="w-full p-4 bg-black/20 rounded-xl border border-white/10 focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none text-white transition-all hover:bg-black/30 placeholder-gray-500"
                            />
                        ) : (
                            <input
                                type="text"
                                value={liveInterface}
                                onChange={(e) => setLiveInterface(e.target.value)}
                                placeholder="Network Interface (e.g., eth0, Wi-Fi)"
                                className="w-full p-4 bg-black/20 rounded-xl border border-white/10 focus:ring-2 focus:ring-green-500 focus:border-transparent outline-none text-white transition-all hover:bg-black/30 placeholder-gray-500"
                            />
                        )}

                        <div className="flex space-x-4 pt-2">
                            <button onClick={handleStart} className="flex-1 bg-gradient-to-r from-blue-600 to-blue-500 hover:from-blue-500 hover:to-blue-400 text-white py-3 rounded-xl font-bold shadow-lg hover:shadow-blue-500/20 hover:-translate-y-0.5 transition-all flex items-center justify-center space-x-2">
                                <Play size={18} fill="currentColor" /> <span>{monitorStatus.monitoring ? 'Restart Monitoring' : 'Start Monitoring'}</span>
                            </button>
                            <button onClick={handleStop} disabled={!monitorStatus.monitoring} className="flex-1 bg-gradient-to-r from-red-600 to-red-500 hover:from-red-500 hover:to-red-400 disabled:from-gray-700 disabled:to-gray-800 disabled:text-gray-500 text-white py-3 rounded-xl font-bold shadow-lg hover:shadow-red-500/20 hover:-translate-y-0.5 transition-all flex items-center justify-center space-x-2">
                                <Square size={18} fill="currentColor" /> <span>Stop Monitoring</span>
                            </button>
                        </div>
                    </div>
                </div>
            </div>

            {/* Quick Stats */}
            <div className="grid grid-cols-2 md:grid-cols-4 gap-6">
                <div className="glass-panel p-6 flex items-center space-x-4 border-l-4 border-blue-500 hover:bg-white/10 transition-colors cursor-default">
                    <div className="p-3 bg-blue-500/20 rounded-full"><Activity className="text-blue-400" size={22} /></div>
                    <div>
                        <p className="text-gray-400 text-xs font-bold uppercase tracking-wider">Total Alerts</p>
                        <p className="text-3xl font-black text-white">{quickStats.total.toLocaleString()}</p>
                    </div>
                </div>
                <div className="glass-panel p-6 flex items-center space-x-4 border-l-4 border-rose-600 hover:bg-white/10 transition-colors cursor-default">
                    <div className="p-3 bg-rose-600/20 rounded-full"><Flame className="text-rose-400" size={22} /></div>
                    <div>
                        <p className="text-gray-400 text-xs font-bold uppercase tracking-wider">Critical</p>
                        <p className="text-3xl font-black text-white">{quickStats.critical.toLocaleString()}</p>
                    </div>
                </div>
                <div className="glass-panel p-6 flex items-center space-x-4 border-l-4 border-red-500 hover:bg-white/10 transition-colors cursor-default">
                    <div className="p-3 bg-red-500/20 rounded-full"><AlertOctagon className="text-red-400" size={22} /></div>
                    <div>
                        <p className="text-gray-400 text-xs font-bold uppercase tracking-wider">High Severity</p>
                        <p className="text-3xl font-black text-white">{quickStats.high.toLocaleString()}</p>
                    </div>
                </div>
                <div className="glass-panel p-6 flex items-center space-x-4 border-l-4 border-purple-500 hover:bg-white/10 transition-colors cursor-default">
                    <div className="p-3 bg-purple-500/20 rounded-full"><ShieldAlert className="text-purple-400" size={22} /></div>
                    <div>
                        <p className="text-gray-400 text-xs font-bold uppercase tracking-wider">DDoS Events</p>
                        <p className="text-3xl font-black text-white">{quickStats.ddos.toLocaleString()}</p>
                    </div>
                </div>
            </div>
        </div>
    );
}
