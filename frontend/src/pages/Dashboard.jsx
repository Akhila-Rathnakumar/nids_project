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
import { Activity, Shield, AlertTriangle, Radio, Ban, Search, X, Eye, Clock, Zap, CheckCircle } from 'lucide-react';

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
        threat_type: null,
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

    // NEW: Incident Timeline
    const [timeline, setTimeline] = useState({
        start_time: null,
        escalation_time: null,
        recovery_time: null,
        incident_type: null,
        history: []
    });

    // NEW: Live Packet Inspector
    const [flowsData, setFlowsData] = useState([]);
    const [selectedFlow, setSelectedFlow] = useState(null);
    const [hasTraffic, setHasTraffic] = useState(false);  // true when monitoring produces real data
    const [isMonitoring, setIsMonitoring] = useState(false);
    const [previousSignal, setPreviousSignal] = useState(null);
    const [toastMessage, setToastMessage] = useState(null);

    useEffect(() => {
        fetchData();
        const interval = setInterval(fetchData, 3000);
        return () => clearInterval(interval);
    }, []);

    useEffect(() => {
        const currentSignal = {
            status: stats.network_status,
            threatType: stats.threat_type,
        };
        const currentStatus = currentSignal.status;
        if (!currentStatus) return;

        if (previousSignal === null) {
            setPreviousSignal(currentSignal);
            return;
        }

        if (
            currentSignal.status === previousSignal.status &&
            currentSignal.threatType === previousSignal.threatType
        ) {
            return;
        }

        const nextToast = getStateChangeToast(previousSignal, currentSignal);
        if (nextToast) {
            setToastMessage({
                id: Date.now(),
                ...nextToast,
            });
        }

        setPreviousSignal(currentSignal);
    }, [previousSignal, stats.network_status, stats.threat_type]);

    useEffect(() => {
        if (!toastMessage?.autoClose) return;

        const timeoutId = setTimeout(() => {
            setToastMessage((currentToast) => (
                currentToast?.id === toastMessage.id ? null : currentToast
            ));
        }, toastMessage.autoClose);

        return () => clearTimeout(timeoutId);
    }, [toastMessage]);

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

            // 3. Events + Timeline
            const eventsRes = await axios.get('/api/dashboard/events');
            if (eventsRes.data.success) {
                setEvents(eventsRes.data.data);
                if (eventsRes.data.timeline) {
                    setTimeline(eventsRes.data.timeline);
                }
            }

            // 4. Mitigation Status
            const mitigationRes = await axios.get('/api/dashboard/mitigation');
            if (mitigationRes.data.success) {
                setMitigation(mitigationRes.data.data);
            }

            // 5. NEW: Live Flows for Packet Inspector
            const flowsRes = await axios.get('/api/dashboard/flows');
            if (flowsRes.data.success) {
                setFlowsData(flowsRes.data.data);
            }
        } catch (err) {
            console.error("Dashboard fetch error:", err);
        }
    };

    const updateTrafficCharts = (data) => {
        if (!data.timestamps || data.timestamps.length === 0) return;

        // Detect whether any real traffic has been captured
        const totalPkts = (data.packets || []).reduce((a, b) => a + b, 0);
        const hasReal = totalPkts > 0;
        setHasTraffic(hasReal);
        // Track monitoring state: if we have active flows in stats, we're monitoring
        setIsMonitoring(stats.active_flows > 0 || hasReal);

        setTrafficData({
            labels: data.timestamps,
            datasets: [
                {
                    label: 'Pkts/s',
                    data: data.packets,
                    borderColor: '#2563eb',
                    backgroundColor: 'rgba(37, 99, 235, 0.1)',
                    tension: 0.4,
                    fill: true,
                    yAxisID: 'y',
                    pointRadius: hasReal ? 0 : 0,
                    borderWidth: 2,
                },
                {
                    label: 'Bytes/s',
                    data: data.bytes,
                    borderColor: '#10b981',
                    backgroundColor: 'rgba(16, 185, 129, 0.1)',
                    tension: 0.4,
                    fill: true,
                    yAxisID: 'y1',
                    pointRadius: 0,
                    borderWidth: 2,
                }
            ]
        });

        setThreatData({
            labels: data.timestamps,
            datasets: [{
                label: 'Threat Probability',
                data: data.threat_probability || new Array(data.timestamps.length).fill(0),
                borderColor: '#f59e0b',
                backgroundColor: 'rgba(245, 158, 11, 0.2)',
                tension: 0.4,
                fill: true,
                pointRadius: 0,
                borderWidth: 2,
            }]
        });
    };

    // Chart Configuration: Global Animation Disable for Speed
    const chartOptions = {
        animation: false,
        responsive: true,
        maintainAspectRatio: false,
        elements: {
            point: { radius: 0 } // Performance: Don't draw individual points
        },
        scales: {
            y: { beginAtZero: true, grid: { color: 'rgba(255, 255, 255, 0.05)' } },
            x: { grid: { display: false } }
        }
    };

    const updateProtocolChart = (dist) => {
        if (!dist) return;
        const labels = Object.keys(dist);
        const data = Object.values(dist);
        setProtocolData({
            labels,
            datasets: [{ data, backgroundColor: ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6'], borderWidth: 0 }]
        });
    };

    const updateSourceChart = (sources) => {
        if (!sources) return;
        const labels = Object.keys(sources);
        const data = Object.values(sources);
        setSourceData({
            labels,
            datasets: [{ label: 'Packets', data, backgroundColor: 'rgba(59, 130, 246, 0.5)', borderColor: '#3b82f6', borderWidth: 1 }]
        });
    };

    const updatePortChart = (ports) => {
        if (!ports) return;
        const labels = Object.keys(ports);
        const data = Object.values(ports);
        setPortData({
            labels,
            datasets: [{ label: 'Packets', data, backgroundColor: 'rgba(168, 85, 247, 0.5)', borderColor: '#a855f7', borderWidth: 1 }]
        });
    };

    const updateSizeChart = (sizes) => {
        if (!sizes) return;
        const labels = Object.keys(sizes);
        const data = Object.values(sizes);
        setSizeData({
            labels,
            datasets: [{ data, backgroundColor: ['#10b981', '#f59e0b', '#ef4444'], borderWidth: 0 }]
        });
    };

    const getStatusColor = (state) => {
        if (state === 'NORMAL') return 'text-green-500';
        if (state === 'THREAT') return 'text-orange-500';
        if (state === 'DDOS_PREDICTED') return 'text-amber-500';
        if (state === 'DDOS_DETECTED') return 'text-red-500';
        return 'text-gray-500';
    };

    const getStatusTextClass = (status) => {
        if (status === 'THREAT' || status.startsWith('DDOS')) return 'animate-pulse';
        return '';
    };

    const getProbColor = (prob) => {
        if (prob >= 0.75) return 'text-red-400';
        if (prob >= 0.50) return 'text-amber-400';
        return 'text-green-400';
    };

    const getProbBg = (prob) => {
        if (prob >= 0.75) return 'bg-red-500';
        if (prob >= 0.50) return 'bg-amber-500';
        return 'bg-green-500';
    };

    // Multi-class prediction badge style
    const getPredictionStyle = (pred) => {
        const simplified = String(pred || '').toLowerCase();
        if (simplified.includes('ddos_detected') || simplified === 'ddos detected') return { bg: 'bg-red-500/20', text: 'text-red-300', border: 'border-red-500/40' };
        if (simplified.includes('ddos_predicted') || simplified === 'ddos predicted') return { bg: 'bg-amber-500/20', text: 'text-amber-300', border: 'border-amber-500/40' };
        if (simplified.includes('threat') || simplified.includes('detected')) return { bg: 'bg-orange-500/20', text: 'text-orange-300', border: 'border-orange-500/40' };
        return { bg: 'bg-green-500/20', text: 'text-green-300', border: 'border-green-500/40' };
    };

    const getRowBg = (pred) => {
        const simplified = String(pred || '').toLowerCase();
        if (simplified.includes('ddos_detected')) return 'bg-red-500/5 hover:bg-red-500/10';
        if (simplified.includes('ddos_predicted')) return 'bg-amber-500/5 hover:bg-amber-500/10';
        if (simplified.includes('threat') || simplified.includes('detected')) return 'bg-orange-500/5 hover:bg-orange-500/10';
        return 'hover:bg-white/10';
    };

    const getSeverityBorderClass = (severity) => {
        if (severity === 'INFO') return 'border-green-500';
        if (severity === 'HIGH') return 'border-amber-500';
        if (severity === 'CRITICAL') return 'border-red-500';
        return 'border-blue-500';
    };

    const getSeverityTextClass = (severity) => {
        if (severity === 'INFO') return 'text-green-400';
        if (severity === 'HIGH') return 'text-amber-400';
        if (severity === 'CRITICAL') return 'text-red-400';
        return 'text-blue-300';
    };

    const formatPercent = (value) => `${(Number(value || 0) * 100).toFixed(1)}%`;
    const networkStatusLabel = getStatusDisplay(stats.network_status, stats.threat_type);

    const hasActiveIncident = timeline.start_time && !timeline.recovery_time;
    const hasRecentIncident = timeline.start_time !== null;

    return (
        <div className="space-y-10">
        <NetworkStateBanner
            networkStatus={stats.network_status}
            threatType={stats.threat_type}
            threatScore={stats.threat_score}
            ddosRisk={stats.ddos_risk}
        />

        {toastMessage && (
            <ToastNotification
                type={toastMessage.type}
                message={toastMessage.message}
                onClose={() => setToastMessage(null)}
            />
        )}

        {/* Status Cards */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-5">
            <StatusCard
                title="Network Status"
                value={networkStatusLabel}
                icon={<Radio size={24} />}
                color={getStatusColor(stats.network_status, stats.threat_type)}
                valueClassName={getStatusTextClass(stats.network_status)}
                statusDot={stats.network_status === 'NORMAL'}
            />
            <StatusCard title="Active Flows" value={stats.active_flows} icon={<Activity size={24} />} color="text-blue-400" />
            <StatusCard
                title="Threat Score"
                value={formatPercent(stats.threat_score)}
                icon={<Shield size={24} />}
                color={getProbColor(stats.threat_score)}
                progress={stats.threat_score}
            />
            <StatusCard
                title="DDoS Risk"
                value={formatPercent(stats.ddos_risk)}
                icon={<AlertTriangle size={24} />}
                color={getProbColor(stats.ddos_risk)}
                progress={stats.ddos_risk}
            />
        </div>

        {/* === NEW: Incident Timeline === */}
        {hasRecentIncident && (
            <div className="glass-panel p-6">
                <h3 className="text-lg font-bold mb-6 text-white/90 flex items-center">
                    <Clock className="mr-2 text-cyan-400" size={20} /> Incident Timeline
                    {hasActiveIncident && (
                        <span className="ml-3 px-3 py-1 text-xs font-bold bg-red-500/20 text-red-300 rounded-full border border-red-500/30 animate-pulse">
                            ACTIVE
                        </span>
                    )}
                </h3>

                <div className="relative flex items-center justify-between px-4">
                    {/* Connecting Line */}
                    <div className="absolute top-1/2 left-8 right-8 h-0.5 bg-gradient-to-r from-green-500 via-amber-500 to-red-500 opacity-30 -translate-y-1/2 rounded-full"></div>

                    {/* Start Time */}
                    <TimelineMarker
                        icon={<Clock size={18} />}
                        label="Start Time"
                        time={timeline.start_time}
                        color="green"
                        active={!!timeline.start_time}
                    />

                    {/* Escalation Point */}
                    <TimelineMarker
                        icon={<Zap size={18} />}
                        label="Escalation"
                        time={timeline.escalation_time}
                        color="amber"
                        active={!!timeline.escalation_time}
                        subtitle={timeline.incident_type === 'DDOS' || timeline.incident_type === 'DDOS_DETECTED' ? 'DDoS Confirmed' : null}
                    />

                    {/* Recovery Time */}
                    <TimelineMarker
                        icon={<CheckCircle size={18} />}
                        label="Recovery"
                        time={hasActiveIncident ? 'Ongoing' : timeline.recovery_time}
                        color="cyan"
                        active={!!timeline.recovery_time}
                        subtitle={hasActiveIncident ? 'Awaiting resolution' : null}
                    />
                </div>

                {/* Past Incidents */}
                {timeline.history && timeline.history.length > 0 && (
                    <div className="mt-6 pt-4 border-t border-white/10">
                        <p className="text-xs text-gray-500 uppercase tracking-wider mb-3">Recent Incidents</p>
                        <div className="space-y-2">
                            {timeline.history.map((inc, i) => {
                                const duration = calcDuration(inc.start_time, inc.recovery_time);
                                const incidentLabel = inc.incident_type === 'DDOS_DETECTED' ? 'DDoS Attack'
                                    : inc.incident_type === 'DDOS_PREDICTED' ? 'DDoS Predicted'
                                    : inc.incident_type === 'THREAT' ? 'Threat'
                                    : inc.incident_type || 'Unknown';
                                return (
                                    <div key={i} className="flex items-center gap-3 bg-white/5 rounded-xl px-4 py-3 border border-white/10">
                                        <span className={`px-2 py-0.5 rounded-full text-xs font-bold ${
                                            inc.incident_type === 'DDOS_DETECTED' ? 'bg-red-500/20 text-red-300' :
                                            inc.incident_type === 'DDOS_PREDICTED' ? 'bg-amber-500/20 text-amber-300' :
                                            'bg-orange-500/20 text-orange-300'
                                        }`}>{incidentLabel}</span>
                                        <span className="text-xs text-gray-400 font-mono">
                                            {inc.start_time} → {inc.recovery_time || '?'}
                                        </span>
                                        {duration && <span className="text-xs text-cyan-400 font-semibold">({duration})</span>}
                                        {inc.escalation_time && (
                                            <span className="text-xs text-amber-400/60">esc. {inc.escalation_time}</span>
                                        )}
                                    </div>
                                );
                            })}
                        </div>
                    </div>
                )}
            </div>
        )}

        {/* Main Charts Row */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 glass-panel p-7">
                <h3 className="text-lg font-bold mb-6 text-white/90 flex items-center">
                    <Activity className="mr-2 text-blue-400" size={20} /> Traffic Overview
                    {hasTraffic && <span className="ml-3 w-2 h-2 rounded-full bg-green-400 animate-pulse inline-block" title="Live data" />}
                </h3>
                <div className="h-80 relative">
                    {!hasTraffic && (
                        <div className="absolute inset-0 flex flex-col items-center justify-center z-10 bg-black/30 rounded-xl">
                            <Radio size={32} className="text-gray-500 mb-3" />
                            <p className="text-gray-400 font-semibold">No active traffic</p>
                            <p className="text-gray-600 text-sm mt-1">Start monitoring from the <a href="/app/admin" className="text-blue-400 underline">Admin panel</a></p>
                        </div>
                    )}
                    <Line
                        data={trafficData}
                        options={{
                            ...chartOptions,
                            scales: {
                                y: {
                                    beginAtZero: true,
                                    position: 'left',
                                    title: { display: true, text: 'Pkts/s', color: '#2563eb' },
                                    grid: { color: 'rgba(255, 255, 255, 0.05)' }
                                },
                                y1: {
                                    type: 'linear',
                                    display: true,
                                    position: 'right',
                                    title: { display: true, text: 'Bytes/s', color: '#10b981' },
                                    grid: { drawOnChartArea: false }
                                },
                                x: { grid: { display: false } }
                            }
                        }}
                    />
                </div>
            </div>

            <div className="glass-panel p-7">
                <h3 className="text-lg font-bold mb-6 text-white/90">Protocols</h3>
                <div className="h-80 flex items-center justify-center">
                    {protocolData.labels.length > 0 ? (
                        <Doughnut data={protocolData} options={{ responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: 'white' } } } }} />
                    ) : (
                        <p className="text-gray-400">No protocol data</p>
                    )}
                </div>
            </div>
        </div>

        {/* Advanced Metrics Row */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
            <div className="glass-panel p-7">
                <h3 className="text-lg font-bold mb-5 text-white/90">Top Sources</h3>
                <div className="h-56">
                    <Bar data={sourceData} options={{ indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { x: { beginAtZero: true, grid: { color: 'rgba(255, 255, 255, 0.1)' }, ticks: { color: 'gray' } }, y: { grid: { display: false }, ticks: { color: 'white' } } } }} />
                </div>
            </div>
            <div className="glass-panel p-7">
                <h3 className="text-lg font-bold mb-5 text-white/90">Target Ports</h3>
                <div className="h-56">
                    <Bar data={portData} options={{ responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, grid: { color: 'rgba(255, 255, 255, 0.1)' }, ticks: { color: 'gray' } }, x: { grid: { display: false }, ticks: { color: 'white' } } } }} />
                </div>
            </div>
            <div className="glass-panel p-7">
                <h3 className="text-lg font-bold mb-5 text-white/90">Packet Sizes</h3>
                <div className="h-56 flex items-center justify-center">
                    <Doughnut data={sizeData} options={{ responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'right', labels: { color: 'white' } } }, cutout: '70%', elements: { arc: { borderWidth: 0 } } }} />
                </div>
            </div>
        </div>

        {/* Secondary Charts & Logs */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div className="glass-panel p-7">
                <h3 className="text-lg font-bold mb-6 text-white/90 flex items-center">
                    <Shield className="mr-2 text-amber-500" size={20} /> Threat Probability
                    {hasTraffic && <span className="ml-3 w-2 h-2 rounded-full bg-amber-400 animate-pulse inline-block" title="Live data" />}
                </h3>
                <div className="h-80 relative">
                    {!hasTraffic && (
                        <div className="absolute inset-0 flex flex-col items-center justify-center z-10 bg-black/30 rounded-xl">
                            <Shield size={32} className="text-gray-500 mb-3" />
                            <p className="text-gray-400 font-semibold">Awaiting traffic data</p>
                            <p className="text-gray-600 text-sm mt-1">Run a simulation to see threat scores</p>
                        </div>
                    )}
                    <Line data={threatData} options={{ ...chartOptions, scales: { ...chartOptions.scales, y: { ...chartOptions.scales.y, max: 1 } } }} />
                </div>
            </div>

            <div className="glass-panel p-7 flex flex-col">
                <h3 className="text-lg font-bold mb-6 text-white/90">Event Log</h3>
                <div className="flex-1 overflow-y-auto max-h-80 space-y-2.5 pr-2 custom-scrollbar">
                    {events.length === 0 ? (
                        <p className="text-gray-500 text-center py-4">No recent events</p>
                    ) : (
                        events.map((evt, i) => (
                            <div key={i} className={`flex items-start p-4 bg-white/5 rounded-xl text-sm border-l-4 ${getSeverityBorderClass(evt.severity)} hover:bg-white/10 transition-colors`}>
                                <div className="flex-1">
                                    <div className="flex justify-between mb-1">
                                        <span className={`font-bold ${getSeverityTextClass(evt.severity)}`}>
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

        {/* === NEW: Live Packet Inspector === */}
        <div className="glass-panel p-7">
            <h3 className="text-lg font-bold mb-6 text-white/90 flex items-center">
                <Eye className="mr-2 text-cyan-400" size={20} /> Live Packet Inspector
                <span className="ml-3 text-xs text-gray-500 font-normal">Click any flow for details</span>
            </h3>

            <div className="overflow-x-auto max-h-80 custom-scrollbar">
                <table className="w-full text-left text-sm">
                    <thead className="bg-white/5 sticky top-0 z-10">
                        <tr>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Time</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Source</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Destination</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Proto</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Pkts</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Bytes</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Prediction</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Confidence</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Threat P</th>
                            <th className="p-3 font-bold text-xs uppercase tracking-wider text-gray-400">Reason</th>
                        </tr>
                    </thead>
                    <tbody className="divide-y divide-white/5">
                        {flowsData.length === 0 ? (
                            <tr><td colSpan="10" className="p-6 text-center text-gray-500">No flow data yet — start monitoring to see flows</td></tr>
                        ) : (
                            flowsData.map((flow, i) => {
                                const pred = flow.prediction || (flow.is_ddos ? 'DDoS' : 'Normal');
                                const conf = flow.confidence ?? flow.ddos_probability ?? 0;
                                const style = getPredictionStyle(pred);
                                return (
                                    <tr
                                        key={i}
                                        onClick={() => setSelectedFlow(flow)}
                                        className={`cursor-pointer transition-colors ${getRowBg(pred)}`}
                                    >
                                        <td className="p-3 text-xs font-mono text-gray-400">{flow.timestamp}</td>
                                        <td className="p-3 font-mono text-gray-300">{flow.src_ip}:{flow.src_port}</td>
                                        <td className="p-3 font-mono text-gray-300">{flow.dst_ip}:{flow.dst_port}</td>
                                        <td className="p-3">
                                            <span className="px-2 py-0.5 rounded text-xs font-bold bg-blue-500/20 text-blue-300">{flow.protocol}</span>
                                        </td>
                                        <td className="p-3 text-white">{flow.packet_count}</td>
                                        <td className="p-3 text-white">{flow.byte_count}</td>
                                        <td className="p-3">
                                            <span className={`px-2 py-0.5 rounded-full text-xs font-bold border ${style.bg} ${style.text} ${style.border}`}>
                                                {pred}
                                            </span>
                                        </td>
                                        <td className="p-3">
                                            <span className={`font-bold font-mono ${style.text}`}>
                                                {(conf * 100).toFixed(1)}%
                                            </span>
                                        </td>
                                        <td className="p-3">
                                            <span className={`font-bold ${getProbColor(flow.threat_probability)}`}>
                                                {(flow.threat_probability ?? 0).toFixed(3)}
                                            </span>
                                        </td>
                                        <td className="p-3 text-xs text-gray-400 max-w-[180px] truncate">{flow.detection_reason}</td>
                                    </tr>
                                );
                            })
                        )}
                    </tbody>
                </table>
            </div>
        </div>

        {/* Mitigation & IP Reputation Panel */}
        <div className="glass-panel p-7">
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

        {/* === Flow Detail Modal === */}
        {selectedFlow && (
            <FlowDetailModal flow={selectedFlow} onClose={() => setSelectedFlow(null)} />
        )}
    </div>
);
}

/* ===========================
   COMPONENTS
   =========================== */

function StatusCard({ title, value, icon, color, valueClassName = '', progress = null, statusDot = false }) {
    return (
        <div className="glass-panel glass-panel-hover p-6 flex items-center justify-between group cursor-default">
            <div className="flex-1 pr-4">
                <div className="flex items-center gap-2 mb-2">
                    <h4 className="text-gray-400 text-xs font-bold uppercase tracking-wider">{title}</h4>
                    {statusDot && <span className="w-2.5 h-2.5 rounded-full bg-green-400 animate-pulse"></span>}
                </div>
                <p className={`text-3xl font-black ${color} ${valueClassName} drop-shadow-sm`}>{value}</p>
                {progress !== null && (
                    <div className="mt-3 w-full h-2 bg-white/10 rounded-full overflow-hidden">
                        <div
                            className={`h-full rounded-full transition-all duration-500 ${getProgressBarColor(progress)}`}
                            style={{ width: `${Math.min(Number(progress || 0) * 100, 100)}%` }}
                        />
                    </div>
                )}
            </div>
            <div className={`p-4 rounded-2xl bg-white/5 border border-white/5 group-hover:scale-110 transition-transform duration-300 ${getIconColorClass(color)}`}>
                {icon}
            </div>
        </div>
    );
}

function NetworkStateBanner({ networkStatus, threatType, threatScore, ddosRisk }) {
    const confidence = networkStatus === 'DDOS_DETECTED' ? ddosRisk : threatScore;
    const banner = getBannerConfig(networkStatus, threatType, confidence);

    return (
        <div className={`w-full rounded-2xl border p-6 ${banner.bgClass}`}>
            <div className="flex items-start gap-5">
                <div className="mt-1 flex h-14 w-14 items-center justify-center rounded-full bg-white/10 text-3xl">
                    <span>{banner.icon}</span>
                </div>
                <div className="flex-1">
                    <p className={`text-3xl font-black ${getBannerTitleClass(banner.color)}`}>{banner.title}</p>
                    <p className={`mt-1 ${getBannerBodyClass(banner.color)}`}>{banner.subtitle}</p>
                    {banner.confidence && (
                        <p className={`mt-3 text-sm font-semibold ${getBannerBodyClass(banner.color)}`}>
                            Confidence: {banner.confidence}
                        </p>
                    )}
                </div>
            </div>
        </div>
    );
}

function ToastNotification({ type, message, onClose }) {
    const tone = {
        warning: 'bg-amber-500/95 border-amber-300/40 text-slate-950',
        attention: 'bg-orange-500/95 border-orange-300/40 text-slate-950',
        critical: 'bg-red-600/95 border-red-300/30 text-white',
        success: 'bg-green-500/95 border-green-300/40 text-slate-950',
    }[type] || 'bg-slate-800/95 border-white/10 text-white';

    return (
        <div className="fixed top-6 right-6 z-50 max-w-sm">
            <div className={`flex items-start gap-3 rounded-2xl border px-4 py-3 shadow-2xl backdrop-blur ${tone}`}>
                <div className="flex-1">
                    <p className="text-sm font-bold">{message}</p>
                </div>
                <button onClick={onClose} className="text-lg leading-none opacity-80 hover:opacity-100">
                    ×
                </button>
            </div>
        </div>
    );
}

function calcDuration(startTime, endTime) {
    if (!startTime || !endTime) return null;
    try {
        const toSec = (t) => { const p = t.split(':').map(Number); return p[0] * 3600 + p[1] * 60 + p[2]; };
        let diff = toSec(endTime) - toSec(startTime);
        if (diff < 0) diff += 86400;
        if (diff < 60) return `${diff}s`;
        const m = Math.floor(diff / 60);
        const s = diff % 60;
        return s > 0 ? `${m}m ${s}s` : `${m}m`;
    } catch { return null; }
}

function formatThreatTypeLabel(threatType) {
    const value = String(threatType || '').trim();
    if (!value || value.toLowerCase() === 'none') return null;
    const simplified = value.toLowerCase().replace(/[_\s-]+/g, '');
    if (simplified === 'ddospredicted') return 'DDoS Predicted';
    if (simplified === 'ddosdetected' || simplified === 'ddos') return 'DDoS Detected';
    if (simplified.includes('portscan')) return 'PortScan';
    if (simplified.includes('bruteforce') || simplified.includes('ftppatator') || simplified.includes('sshpatator')) {
        return 'BruteForce';
    }
    if (simplified.includes('bot')) return 'Botnet';
    if (simplified === 'benign' || simplified === 'normal') return null;
    if (simplified === 'threat' || simplified === 'mlthreat') return 'Threat Detected';
    return value.replace(/_/g, ' ');
}

function getProgressBarColor(value) {
    const numericValue = Number(value || 0);
    if (numericValue >= 0.7) return 'bg-red-500';
    if (numericValue >= 0.4) return 'bg-amber-500';
    return 'bg-green-500';
}

function formatPercentValue(value) {
    return `${(Number(value || 0) * 100).toFixed(1)}%`;
}

function getNetworkStatusLabel(networkStatus, threatType) {
    const formattedThreatType = formatThreatTypeLabel(threatType);
    if (networkStatus === 'NORMAL') return 'Network Normal';
    if (networkStatus === 'DDOS_PREDICTED') return 'DDoS Predicted';
    if (networkStatus === 'DDOS_DETECTED') return 'DDoS Detected';
    if (networkStatus === 'THREAT') return formattedThreatType || 'Threat Detected';
    return formattedThreatType || networkStatus || 'Unknown';
}

function getBannerConfigLegacy(networkStatus, threatType, confidence) {
    const formattedThreatType = formatThreatTypeLabel(threatType);

    switch (networkStatus) {
        case 'NORMAL':
            return {
                icon: '✓',
                title: 'Network Normal',
                subtitle: 'All monitored traffic is currently within expected bounds.',
                containerClass: 'bg-green-500/10 border-green-500/30',
                iconClass: 'bg-green-500/15',
                titleClass: 'text-green-200',
                bodyClass: 'text-green-100/80',
            };

        case 'THREAT':
            return {
                icon: '⚠',
                title: formattedThreatType || 'Threat Detected',
                subtitle: 'Non-DDoS attack activity detected on the network.',
                containerClass: 'bg-orange-500/10 border-orange-500/30',
                iconClass: 'bg-orange-500/15',
                titleClass: 'text-orange-200',
                bodyClass: 'text-orange-100/90',
            };

        case 'DDOS_PREDICTED':
            return {
                icon: '⚠',
                title: 'DDoS Predicted',
                subtitle: 'Early attack signature detected - monitoring closely.',
                containerClass: 'bg-amber-500/10 border-amber-500/30',
                iconClass: 'bg-amber-500/15',
                titleClass: 'text-amber-200',
                bodyClass: 'text-amber-100/90',
                confidence: confidence ? `${(Number(confidence) * 100).toFixed(1)}%` : null
            };

        case 'DDOS_DETECTED':
            return {
                icon: '🚨',
                title: 'DDoS Attack Detected',
                subtitle: 'Confirmed attack in progress - immediate action required.',
                containerClass: 'bg-red-500/20 border-red-500/50',
                iconClass: 'bg-red-500/20',
                titleClass: 'text-red-200',
                bodyClass: 'text-red-100/90',
                confidence: confidence ? `${(Number(confidence) * 100).toFixed(1)}%` : null
            };

        default:
            return {
                icon: '?',
                title: 'Unknown Status',
                subtitle: 'System is in an undefined state.',
                containerClass: 'bg-gray-500/10 border-gray-500/30',
                iconClass: 'bg-gray-500/15',
                titleClass: 'text-gray-200',
                bodyClass: 'text-gray-100/70',
            };
    }
}

function getStatusDisplay(state, threatType) {
    const formattedThreatType = formatThreatTypeLabel(threatType);
    if (state === 'NORMAL') return 'Network Normal';
    if (state === 'THREAT') return formattedThreatType || 'Threat Detected';
    if (state === 'DDOS_PREDICTED') return 'DDoS Predicted';
    if (state === 'DDOS_DETECTED') return 'DDoS Detected';
    return state || 'Unknown';
}

function getBannerConfig(state, threatType, confidence) {
    const formattedThreatType = formatThreatTypeLabel(threatType);

    switch (state) {
        case 'NORMAL':
            return {
                title: 'Network Normal',
                subtitle: 'All systems operating normally',
                color: 'green',
                bgClass: 'bg-green-500/10 border-green-500/30',
                icon: '🟢'
            };
        case 'THREAT':
            return {
                title: `⚠ ${formattedThreatType || 'Threat Detected'}`,
                subtitle: 'Non-DDoS attack activity detected',
                color: 'orange',
                bgClass: 'bg-orange-500/10 border-orange-500/30',
                icon: '⚠'
            };
        case 'DDOS_PREDICTED':
            return {
                title: 'DDoS Predicted',
                subtitle: 'Early attack signature detected - monitoring closely',
                color: 'amber',
                bgClass: 'bg-amber-500/10 border-amber-500/30',
                icon: '⚠',
                confidence: `${(Number(confidence || 0) * 100).toFixed(1)}%`
            };
        case 'DDOS_DETECTED':
            return {
                title: '🚨 DDoS Attack Detected',
                subtitle: 'Active attack in progress - immediate action required',
                color: 'red',
                bgClass: 'bg-red-500/20 border-red-500/50',
                icon: '🚨',
                confidence: `${(Number(confidence || 0) * 100).toFixed(1)}%`
            };
        default:
            return {
                title: 'Unknown State',
                subtitle: 'System status unavailable',
                color: 'gray',
                bgClass: 'bg-gray-500/10 border-gray-500/30',
                icon: '❓'
            };
    }
}

function getBannerTitleClass(color) {
    if (color === 'green') return 'text-green-200';
    if (color === 'orange') return 'text-orange-200';
    if (color === 'amber') return 'text-amber-200';
    if (color === 'red') return 'text-red-200';
    return 'text-gray-200';
}

function getBannerBodyClass(color) {
    if (color === 'green') return 'text-green-100/80';
    if (color === 'orange') return 'text-orange-100/90';
    if (color === 'amber') return 'text-amber-100/90';
    if (color === 'red') return 'text-red-100/90';
    return 'text-gray-100/70';
}

function getStateChangeToast(previousSignal, currentSignal) {
    const previousStatus = previousSignal?.status;
    const currentStatus = currentSignal?.status;
    const currentThreatType = formatThreatTypeLabel(currentSignal?.threatType);

    if (currentStatus === 'NORMAL' && previousStatus && previousStatus !== 'NORMAL') {
        return {
            type: 'success',
            message: 'Network returned to normal',
            autoClose: 5000,
        };
    }

    if (currentStatus === 'DDOS_DETECTED' && previousStatus !== 'DDOS_DETECTED') {
        return {
            type: 'critical',
            message: '🚨 DDoS Attack Detected',
            autoClose: null,
        };
    }

    if (currentStatus === 'DDOS_PREDICTED' && previousStatus !== 'DDOS_PREDICTED') {
        return {
            type: 'warning',
            message: '⚠ DDoS Predicted',
            autoClose: 8000,
        };
    }

    if (currentStatus === 'THREAT' && previousStatus !== 'THREAT') {
        return {
            type: 'warning',
            message: currentThreatType || 'Threat Detected',
            autoClose: 8000,
        };
    }

    return null;
}

function getIconColorClass(color) {
    if (String(color).includes('red')) return 'text-red-400';
    if (String(color).includes('amber')) return 'text-amber-400';
    if (String(color).includes('green')) return 'text-green-400';
    if (String(color).includes('blue')) return 'text-blue-400';
    return color;
}

function TimelineMarker({ icon, label, time, color, active, subtitle }) {
    const colorMap = {
        green: { bg: 'bg-green-500', ring: 'ring-green-500/30', text: 'text-green-400', glow: 'shadow-green-500/20' },
        amber: { bg: 'bg-amber-500', ring: 'ring-amber-500/30', text: 'text-amber-400', glow: 'shadow-amber-500/20' },
        red: { bg: 'bg-red-500', ring: 'ring-red-500/30', text: 'text-red-400', glow: 'shadow-red-500/20' },
        cyan: { bg: 'bg-cyan-500', ring: 'ring-cyan-500/30', text: 'text-cyan-400', glow: 'shadow-cyan-500/20' },
    };
    const c = colorMap[color] || colorMap.green;

    return (
        <div className="relative z-10 flex flex-col items-center">
            <div className={`w-12 h-12 rounded-full flex items-center justify-center ring-4 transition-all duration-500 ${active ? `${c.bg} ${c.ring} shadow-lg ${c.glow}` : 'bg-white/10 ring-white/10'
                }`}>
                <span className={active ? 'text-white' : 'text-gray-500'}>{icon}</span>
            </div>
            <p className={`mt-2 text-xs font-bold uppercase tracking-wider ${active ? c.text : 'text-gray-600'}`}>{label}</p>
            <p className={`text-sm font-mono font-bold ${active ? 'text-white' : 'text-gray-700'}`}>
                {time || '--:--:--'}
            </p>
            {subtitle && <p className="text-xs text-amber-400/70 mt-0.5">{subtitle}</p>}
        </div>
    );
}

function FlowDetailModal({ flow, onClose }) {
    const getProbColor = (prob) => {
        if (prob >= 0.7) return 'text-red-400';
        if (prob >= 0.4) return 'text-amber-400';
        return 'text-green-400';
    };

    const getProbBg = (prob) => {
        if (prob >= 0.7) return 'bg-red-500';
        if (prob >= 0.4) return 'bg-amber-500';
        return 'bg-green-500';
    };

    const pred = flow.prediction || (flow.is_ddos ? 'DDoS' : 'Normal');
    const conf = flow.confidence ?? flow.ddos_probability ?? 0;
    const predStyle = {
        DDoS: { bg: 'bg-red-500/20 border-red-500/40', text: 'text-red-300' },
        Threat: { bg: 'bg-amber-500/20 border-amber-500/40', text: 'text-amber-300' },
        Normal: { bg: 'bg-green-500/20 border-green-500/40', text: 'text-green-300' },
    }[pred] || { bg: 'bg-green-500/20 border-green-500/40', text: 'text-green-300' };

    return (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm" onClick={onClose}>
            <div className="glass-panel p-8 w-full max-w-2xl mx-4 max-h-[90vh] overflow-y-auto border border-white/20 shadow-2xl" onClick={(e) => e.stopPropagation()}>
                <div className="flex items-center justify-between mb-6">
                    <h3 className="text-xl font-black text-white flex items-center">
                        <Eye className="mr-3 text-cyan-400" size={22} /> Flow Inspector
                    </h3>
                    <button onClick={onClose} className="p-2 hover:bg-white/10 rounded-xl transition-colors">
                        <X size={20} className="text-gray-400" />
                    </button>
                </div>

                {/* IDS Prediction Banner */}
                <div className={`flex items-center justify-between rounded-xl px-5 py-3 mb-6 border ${predStyle.bg}`}>
                    <div>
                        <p className="text-xs text-gray-400 uppercase tracking-wider mb-0.5">IDS Verdict</p>
                        <p className={`text-2xl font-black ${predStyle.text}`}>{pred}</p>
                    </div>
                    <div className="text-right">
                        <p className="text-xs text-gray-400 uppercase tracking-wider mb-0.5">Confidence</p>
                        <p className={`text-2xl font-black font-mono ${predStyle.text}`}>{(conf * 100).toFixed(1)}%</p>
                    </div>
                </div>

                {/* Flow Identity */}
                <div className="bg-white/5 rounded-xl p-4 mb-6 border border-white/10">
                    <div className="grid grid-cols-2 gap-4">
                        <div>
                            <p className="text-xs text-gray-500 uppercase tracking-wider">Source</p>
                            <p className="font-mono text-white font-bold">{flow.src_ip}:{flow.src_port}</p>
                        </div>
                        <div>
                            <p className="text-xs text-gray-500 uppercase tracking-wider">Destination</p>
                            <p className="font-mono text-white font-bold">{flow.dst_ip}:{flow.dst_port}</p>
                        </div>
                        <div>
                            <p className="text-xs text-gray-500 uppercase tracking-wider">Protocol</p>
                            <span className="px-3 py-1 rounded-full text-xs font-bold bg-blue-500/20 text-blue-300 border border-blue-500/30">{flow.protocol}</span>
                        </div>
                        <div>
                            <p className="text-xs text-gray-500 uppercase tracking-wider">Time</p>
                            <p className="font-mono text-gray-300">{flow.timestamp}</p>
                        </div>
                    </div>
                </div>

                {/* Flow Stats */}
                <div className="mb-6">
                    <h4 className="text-sm font-bold text-gray-400 uppercase tracking-wider mb-3">Flow Statistics</h4>
                    <div className="grid grid-cols-3 gap-4">
                        <StatBox label="Duration" value={`${flow.duration}s`} />
                        <StatBox label="Packets" value={flow.packet_count} />
                        <StatBox label="Bytes" value={flow.byte_count} />
                    </div>
                </div>

                {/* ML Features */}
                <div className="mb-6">
                    <h4 className="text-sm font-bold text-gray-400 uppercase tracking-wider mb-3">ML Features</h4>
                    <div className="grid grid-cols-2 gap-3">
                        {flow.features && Object.entries(flow.features).map(([key, val]) => (
                            <div key={key} className="bg-white/5 rounded-lg px-4 py-3 border border-white/5">
                                <p className="text-xs text-gray-500">{key.replace(/_/g, ' ')}</p>
                                <p className="text-white font-bold font-mono">{typeof val === 'number' ? val.toFixed(4) : val}</p>
                            </div>
                        ))}
                    </div>
                </div>

                {/* ML Probability Scores */}
                <div className="mb-6">
                    <h4 className="text-sm font-bold text-gray-400 uppercase tracking-wider mb-3">Legacy ML Scores</h4>
                    <div className="space-y-4">
                        <ProbabilityBar label="Threat Probability" value={flow.threat_probability ?? 0} />
                        <ProbabilityBar label="DDoS Probability" value={flow.ddos_probability ?? 0} />
                    </div>
                </div>

                {/* Detection Reason */}
                <div>
                    <h4 className="text-sm font-bold text-gray-400 uppercase tracking-wider mb-3">Detection Reason</h4>
                    <div className={`p-4 rounded-xl border ${flow.detection_reason === 'Normal traffic' ? 'bg-green-500/10 border-green-500/30' : 'bg-red-500/10 border-red-500/30'}`}>
                        <p className={`font-bold ${flow.detection_reason === 'Normal traffic' ? 'text-green-400' : 'text-red-400'}`}>
                            {flow.detection_reason}
                        </p>
                    </div>
                </div>
            </div>
        </div>
    );
}

function StatBox({ label, value }) {
    return (
        <div className="bg-white/5 rounded-xl p-4 border border-white/10 text-center">
            <p className="text-2xl font-bold text-white">{value}</p>
            <p className="text-xs text-gray-400 uppercase tracking-wider mt-1">{label}</p>
        </div>
    );
}

function ProbabilityBar({ label, value }) {
    const percentage = Math.round(value * 100);
    const color = value >= 0.7 ? 'bg-red-500' : value >= 0.4 ? 'bg-amber-500' : 'bg-green-500';
    const textColor = value >= 0.7 ? 'text-red-400' : value >= 0.4 ? 'text-amber-400' : 'text-green-400';

    return (
        <div>
            <div className="flex justify-between mb-1">
                <span className="text-sm text-gray-300">{label}</span>
                <span className={`text-sm font-bold font-mono ${textColor}`}>{value.toFixed(4)} ({percentage}%)</span>
            </div>
            <div className="w-full h-3 bg-white/10 rounded-full overflow-hidden">
                <div
                    className={`h-full rounded-full transition-all duration-700 ${color}`}
                    style={{ width: `${percentage}%` }}
                />
            </div>
        </div>
    );
}
