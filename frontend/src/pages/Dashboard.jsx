import { useEffect, useState } from 'react';
import { Line, Doughnut, Bar } from 'react-chartjs-2';
import {
    Chart as ChartJS,
    CategoryScale,
    LinearScale,
    PointElement,
    LineElement,
    BarElement,
    Title,
    Tooltip,
    Legend,
    ArcElement,
    Filler
} from 'chart.js';
import axios from 'axios';
import { Activity, Shield, AlertTriangle, Radio, Ban } from 'lucide-react';

ChartJS.register(
    CategoryScale,
    LinearScale,
    PointElement,
    LineElement,
    BarElement,
    Title,
    Tooltip,
    Legend,
    ArcElement,
    Filler
);

export default function Dashboard() {
    const [stats, setStats] = useState({
        network_status: 'NORMAL',
        active_flows: 0,
        threat_score: 0,
        ddos_risk: 0
    });

    const [trafficData, setTrafficData] = useState({ labels: [], datasets: [] });
    const [threatData, setThreatData] = useState({ labels: [], datasets: [] });
    const [protocolData, setProtocolData] = useState({ labels: [], datasets: [] });
    const [sourceData, setSourceData] = useState({ labels: [], datasets: [] });
    const [portData, setPortData] = useState({ labels: [], datasets: [] });
    const [sizeData, setSizeData] = useState({ labels: [], datasets: [] });
    const [events, setEvents] = useState([]);
    const [mitigation, setMitigation] = useState({ ip_reputation: {}, mitigation: {}, summary: {} });

    useEffect(() => {
        fetchData();
        const interval = setInterval(fetchData, 3000);
        return () => clearInterval(interval);
    }, []);

    const fetchData = async () => {
        try {
            // 1. Stats
            const statsRes = await axios.get('/api/dashboard/stats');
            if (statsRes.data.success) {
                setStats(statsRes.data.data);
                updateProtocolChart(statsRes.data.data.protocol_distribution);
                updateSourceChart(statsRes.data.data.top_sources);
                updatePortChart(statsRes.data.data.target_ports);
                updateSizeChart(statsRes.data.data.packet_sizes);
            }

            // 2. Traffic
            const trafficRes = await axios.get('/api/dashboard/traffic?minutes=30');
            if (trafficRes.data.success) {
                updateTrafficCharts(trafficRes.data.data);
            }

            // 3. Events
            const eventsRes = await axios.get('/api/dashboard/events');
            if (eventsRes.data.success) {
                setEvents(eventsRes.data.data);
            }

            // 4. NEW: Mitigation Status
            const mitigationRes = await axios.get('/api/dashboard/mitigation');
            if (mitigationRes.data.success) {
                setMitigation(mitigationRes.data.data);
            }
        } catch (err) {
            console.error("Dashboard fetch error:", err);
        }
    };

    const updateTrafficCharts = (data) => {
        if (!data.timestamps) return;

        // Traffic Line Chart
        setTrafficData({
            labels: data.timestamps,
            datasets: [
                {
                    label: 'Packets',
                    data: data.packets,
                    borderColor: '#2563eb', // blue-600
                    backgroundColor: 'rgba(37, 99, 235, 0.1)',
                    tension: 0.4,
                    fill: true
                },
                {
                    axis: 'y1',
                    label: 'Bytes',
                    data: data.bytes,
                    borderColor: '#10b981', // emerald-500
                    backgroundColor: 'rgba(16, 185, 129, 0.1)',
                    tension: 0.4,
                    fill: true
                }
            ]
        });

        // Threat Line Chart
        setThreatData({
            labels: data.timestamps,
            datasets: [{
                label: 'Threat Probability',
                data: data.threat_probability || new Array(data.timestamps.length).fill(0),
                borderColor: '#f59e0b', // amber-500
                backgroundColor: 'rgba(245, 158, 11, 0.2)',
                tension: 0.4,
                fill: true
            }]
        });
    };

    const updateProtocolChart = (dist) => {
        if (!dist) return;
        const labels = Object.keys(dist);
        const data = Object.values(dist);

        setProtocolData({
            labels,
            datasets: [{
                data,
                backgroundColor: ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6'],
                borderWidth: 0
            }]
        });
    };

    const updateSourceChart = (sources) => {
        if (!sources) return;
        const labels = Object.keys(sources);
        const data = Object.values(sources);
        setSourceData({
            labels,
            datasets: [{
                label: 'Packets',
                data,
                backgroundColor: 'rgba(59, 130, 246, 0.5)',
                borderColor: '#3b82f6',
                borderWidth: 1
            }]
        });
    };

    const updatePortChart = (ports) => {
        if (!ports) return;
        const labels = Object.keys(ports);
        const data = Object.values(ports);
        setPortData({
            labels,
            datasets: [{
                label: 'Packets',
                data,
                backgroundColor: 'rgba(168, 85, 247, 0.5)',
                borderColor: '#a855f7',
                borderWidth: 1
            }]
        });
    };

    const updateSizeChart = (sizes) => {
        if (!sizes) return;
        const labels = Object.keys(sizes);
        const data = Object.values(sizes);
        setSizeData({
            labels,
            datasets: [{
                data,
                backgroundColor: ['#10b981', '#f59e0b', '#ef4444'],
                borderWidth: 0
            }]
        });
    };

    // Helper for status colors
    const getStatusColor = (status) => {
        if (status === 'NORMAL') return 'text-green-500';
        if (status === 'THREAT') return 'text-amber-500';
        if (status === 'DDOS') return 'text-red-500';
        return 'text-gray-500';
    };

    return (
        <div className="space-y-8">
            {/* Status Cards */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
                <StatusCard title="Network Status" value={stats.network_status} icon={<Radio size={24} />} color={getStatusColor(stats.network_status)} />
                <StatusCard title="Active Flows" value={stats.active_flows} icon={<Activity size={24} />} color="text-blue-400" />
                <StatusCard title="Threat Score" value={stats.threat_score.toFixed(3)} icon={<Shield size={24} />} color="text-amber-400" />
                <StatusCard title="DDoS Risk" value={stats.ddos_risk.toFixed(3)} icon={<AlertTriangle size={24} />} color="text-red-400" />
            </div>

            {/* Main Charts Row */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-8">
                <div className="lg:col-span-2 glass-panel p-6">
                    <h3 className="text-lg font-bold mb-6 text-white/90 flex items-center">
                        <Activity className="mr-2 text-blue-400" size={20} /> Traffic Overview
                    </h3>
                    <div className="h-72">
                        <Line data={trafficData} options={{ responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, grid: { color: 'rgba(255, 255, 255, 0.1)' } }, x: { grid: { color: 'rgba(255, 255, 255, 0.1)' } }, y1: { type: 'linear', display: 'auto', position: 'right', grid: { drawOnChartArea: false } } } }} />
                    </div>
                </div>

                <div className="glass-panel p-6">
                    <h3 className="text-lg font-bold mb-6 text-white/90">Protocols</h3>
                    <div className="h-72 flex items-center justify-center">
                        {protocolData.labels.length > 0 ? (
                            <Doughnut data={protocolData} options={{ responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: 'white' } } } }} />
                        ) : (
                            <p className="text-gray-400">No protocol data</p>
                        )}
                    </div>
                </div>
            </div>

            {/* Advanced Metrics Row */}
            <div className="grid grid-cols-1 md:grid-cols-3 gap-8">
                {/* Top Sources */}
                <div className="glass-panel p-6">
                    <h3 className="text-lg font-bold mb-6 text-white/90">Top Sources</h3>
                    <div className="h-56">
                        <Bar
                            data={sourceData}
                            options={{
                                indexAxis: 'y',
                                responsive: true,
                                maintainAspectRatio: false,
                                plugins: { legend: { display: false } },
                                scales: { x: { beginAtZero: true, grid: { color: 'rgba(255, 255, 255, 0.1)' }, ticks: { color: 'gray' } }, y: { grid: { display: false }, ticks: { color: 'white' } } }
                            }}
                        />
                    </div>
                </div>

                {/* Target Ports */}
                <div className="glass-panel p-6">
                    <h3 className="text-lg font-bold mb-6 text-white/90">Target Ports</h3>
                    <div className="h-56">
                        <Bar
                            data={portData}
                            options={{
                                responsive: true,
                                maintainAspectRatio: false,
                                plugins: { legend: { display: false } },
                                scales: { y: { beginAtZero: true, grid: { color: 'rgba(255, 255, 255, 0.1)' }, ticks: { color: 'gray' } }, x: { grid: { display: false }, ticks: { color: 'white' } } }
                            }}
                        />
                    </div>
                </div>

                {/* Packet Sizes */}
                <div className="glass-panel p-6">
                    <h3 className="text-lg font-bold mb-6 text-white/90">Packet Sizes</h3>
                    <div className="h-56 flex items-center justify-center">
                        <Doughnut
                            data={sizeData}
                            options={{
                                responsive: true,
                                maintainAspectRatio: false,
                                plugins: { legend: { position: 'right', labels: { color: 'white' } } },
                                cutout: '70%',
                                elements: { arc: { borderWidth: 0 } }
                            }}
                        />
                    </div>
                </div>
            </div>

            {/* Secondary Charts & Logs */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-8">
                <div className="glass-panel p-6">
                    <h3 className="text-lg font-bold mb-6 text-white/90 flex items-center">
                        <Shield className="mr-2 text-amber-500" size={20} /> Threat Probability
                    </h3>
                    <div className="h-72">
                        <Line data={threatData} options={{ responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, max: 1, grid: { color: 'rgba(255, 255, 255, 0.1)' } }, x: { grid: { color: 'rgba(255, 255, 255, 0.1)' } } } }} />
                    </div>
                </div>

                <div className="glass-panel p-6 flex flex-col">
                    <h3 className="text-lg font-bold mb-6 text-white/90">Event Log</h3>
                    <div className="flex-1 overflow-y-auto max-h-72 space-y-3 pr-2 custom-scrollbar">
                        {events.length === 0 ? (
                            <p className="text-gray-500 text-center py-4">No recent events</p>
                        ) : (
                            events.map((evt, i) => (
                                <div key={i} className="flex items-start p-4 bg-white/5 rounded-xl text-sm border-l-4 border-blue-500 hover:bg-white/10 transition-colors">
                                    <div className="flex-1">
                                        <div className="flex justify-between mb-1">
                                            <span className={`font-bold ${evt.severity === 'HIGH' ? 'text-red-400' : 'text-blue-300'}`}>
                                                {evt.severity || 'INFO'}
                                            </span>
                                            <span className="text-xs text-gray-400 font-mono text-opacity-70">{evt.timestamp}</span>
                                        </div>
                                        <p className="text-gray-300 leading-relaxed">{evt.message}</p>
                                    </div>
                                </div>
                            ))
                        )}
                    </div>
                </div>
            </div>

            {/* NEW: Mitigation & IP Reputation Panel */}
            <div className="glass-panel p-6">
                <h3 className="text-lg font-bold mb-6 text-white/90 flex items-center">
                    <Ban className="mr-2 text-red-500" size={20} /> Simulated Mitigation Status
                </h3>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-6">
                    <div className="bg-white/5 p-4 rounded-xl border border-white/10 text-center">
                        <p className="text-2xl font-bold text-white">{mitigation.summary?.total_flagged || 0}</p>
                        <p className="text-xs text-gray-400 uppercase tracking-wider">Flagged IPs</p>
                    </div>
                    <div className="bg-red-500/10 p-4 rounded-xl border border-red-500/30 text-center">
                        <p className="text-2xl font-bold text-red-400">{mitigation.summary?.high_risk || 0}</p>
                        <p className="text-xs text-gray-400 uppercase tracking-wider">High Risk</p>
                    </div>
                    <div className="bg-purple-500/10 p-4 rounded-xl border border-purple-500/30 text-center">
                        <p className="text-2xl font-bold text-purple-400">{mitigation.summary?.mitigated || 0}</p>
                        <p className="text-xs text-gray-400 uppercase tracking-wider">Mitigated</p>
                    </div>
                </div>

                <div className="overflow-x-auto max-h-64 custom-scrollbar">
                    <table className="w-full text-left text-sm">
                        <thead className="bg-white/5 sticky top-0">
                            <tr>
                                <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">IP Address</th>
                                <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Risk Level</th>
                                <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Score</th>
                                <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Action</th>
                                <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Reason</th>
                            </tr>
                        </thead>
                        <tbody className="divide-y divide-white/5">
                            {Object.keys(mitigation.mitigation || {}).length === 0 ? (
                                <tr><td colSpan="5" className="p-4 text-center text-gray-500">No mitigated IPs</td></tr>
                            ) : (
                                Object.entries(mitigation.mitigation || {}).map(([ip, data]) => (
                                    <tr key={ip} className="hover:bg-white/5">
                                        <td className="p-3 font-mono text-gray-300">{ip}</td>
                                        <td className="p-3">
                                            <span className={`px-2 py-1 rounded-full text-xs font-bold ${mitigation.ip_reputation?.[ip]?.level === 'HIGH' ? 'bg-red-500/20 text-red-300' :
                                                    mitigation.ip_reputation?.[ip]?.level === 'MEDIUM' ? 'bg-amber-500/20 text-amber-300' :
                                                        'bg-green-500/20 text-green-300'
                                                }`}>
                                                {mitigation.ip_reputation?.[ip]?.level || 'LOW'}
                                            </span>
                                        </td>
                                        <td className="p-3 text-white font-bold">{mitigation.ip_reputation?.[ip]?.score || 0}</td>
                                        <td className="p-3">
                                            <span className={`px-2 py-1 rounded text-xs font-bold ${data.action === 'BLACKHOLED' ? 'bg-red-600 text-white' :
                                                    data.action === 'BLOCKED' ? 'bg-orange-500 text-white' :
                                                        'bg-yellow-500 text-black'
                                                }`}>
                                                {data.action}
                                            </span>
                                        </td>
                                        <td className="p-3 text-gray-400">{data.reason}</td>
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

function StatusCard({ title, value, icon, color }) {
    return (
        <div className="glass-panel glass-panel-hover p-6 flex items-center justify-between group cursor-default">
            <div>
                <h4 className="text-gray-400 text-xs font-bold uppercase tracking-wider mb-2">{title}</h4>
                <p className={`text-3xl font-black ${color} drop-shadow-sm`}>{value}</p>
            </div>
            <div className={`p-4 rounded-2xl bg-white/5 border border-white/5 group-hover:scale-110 transition-transform duration-300 ${color.replace('text-', 'text-opacity-80 ')}`}>
                {icon}
            </div>
        </div>
    );
}
