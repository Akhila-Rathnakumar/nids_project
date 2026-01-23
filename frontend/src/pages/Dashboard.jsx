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
import { Activity, Shield, AlertTriangle, Radio } from 'lucide-react';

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
    const [events, setEvents] = useState([]);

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

    // Helper for status colors
    const getStatusColor = (status) => {
        if (status === 'NORMAL') return 'text-green-500';
        if (status === 'THREAT') return 'text-amber-500';
        if (status === 'DDOS') return 'text-red-500';
        return 'text-gray-500';
    };

    return (
        <div className="space-y-6">
            {/* Status Cards */}
            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
                <StatusCard title="Network Status" value={stats.network_status} icon={<Radio size={24} />} color={getStatusColor(stats.network_status)} />
                <StatusCard title="Active Flows" value={stats.active_flows} icon={<Activity size={24} />} color="text-blue-400" />
                <StatusCard title="Threat Score" value={stats.threat_score.toFixed(3)} icon={<Shield size={24} />} color="text-amber-400" />
                <StatusCard title="DDoS Risk" value={stats.ddos_risk.toFixed(3)} icon={<AlertTriangle size={24} />} color="text-red-400" />
            </div>

            {/* Main Charts Row */}
            <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
                <div className="lg:col-span-2 bg-gray-800 p-4 rounded-lg border border-gray-700 shadow">
                    <h3 className="text-lg font-semibold mb-4 text-gray-200">Traffic Overview</h3>
                    <div className="h-64">
                        <Line data={trafficData} options={{ responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true }, y1: { type: 'linear', display: 'auto', position: 'right', grid: { drawOnChartArea: false } } } }} />
                    </div>
                </div>

                <div className="bg-gray-800 p-4 rounded-lg border border-gray-700 shadow">
                    <h3 className="text-lg font-semibold mb-4 text-gray-200">Protocols</h3>
                    <div className="h-64 flex items-center justify-center">
                        {protocolData.labels.length > 0 ? (
                            <Doughnut data={protocolData} options={{ responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom' } } }} />
                        ) : (
                            <p className="text-gray-500">No protocol data</p>
                        )}
                    </div>
                </div>
            </div>

            {/* Secondary Charts & Logs */}
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
                <div className="bg-gray-800 p-4 rounded-lg border border-gray-700 shadow">
                    <h3 className="text-lg font-semibold mb-4 text-gray-200">Threat Probability</h3>
                    <div className="h-64">
                        <Line data={threatData} options={{ responsive: true, maintainAspectRatio: false, scales: { y: { beginAtZero: true, max: 1 } } }} />
                    </div>
                </div>

                <div className="bg-gray-800 p-4 rounded-lg border border-gray-700 shadow flex flex-col">
                    <h3 className="text-lg font-semibold mb-4 text-gray-200">Event Log</h3>
                    <div className="flex-1 overflow-y-auto max-h-64 space-y-2 pr-2 custom-scrollbar">
                        {events.length === 0 ? (
                            <p className="text-gray-500 text-center py-4">No recent events</p>
                        ) : (
                            events.map((evt, i) => (
                                <div key={i} className="flex items-start p-3 bg-gray-700/50 rounded text-sm border-l-2 border-blue-500">
                                    <div className="flex-1">
                                        <div className="flex justify-between mb-1">
                                            <span className={`font-bold ${evt.severity === 'HIGH' ? 'text-red-400' : 'text-blue-300'}`}>
                                                {evt.severity || 'INFO'}
                                            </span>
                                            <span className="text-xs text-gray-400">{evt.timestamp}</span>
                                        </div>
                                        <p className="text-gray-300">{evt.message}</p>
                                    </div>
                                </div>
                            ))
                        )}
                    </div>
                </div>
            </div>
        </div>
    );
}

function StatusCard({ title, value, icon, color }) {
    return (
        <div className="bg-gray-800 p-4 rounded-lg border border-gray-700 shadow flex items-center justify-between">
            <div>
                <h4 className="text-gray-400 text-sm font-medium uppercase">{title}</h4>
                <p className={`text-2xl font-bold mt-1 ${color}`}>{value}</p>
            </div>
            <div className={`p-3 rounded-full bg-gray-700/50 ${color}`}>
                {icon}
            </div>
        </div>
    );
}
