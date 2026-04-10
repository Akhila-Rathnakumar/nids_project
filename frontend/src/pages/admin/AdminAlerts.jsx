import { useState, useEffect } from 'react';
import axios from 'axios';
import { Search, X, Filter } from 'lucide-react';

const SEVERITIES = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

export default function AdminAlerts() {
    const [alerts, setAlerts] = useState([]);
    const [loading, setLoading] = useState(true);
    const [alertTypes, setAlertTypes] = useState(['ALL']);

    // Filter state
    const [filterType, setFilterType] = useState('ALL');
    const [filterSeverity, setFilterSeverity] = useState('ALL');
    const [filterIp, setFilterIp] = useState('');
    const [appliedIp, setAppliedIp] = useState('');

    useEffect(() => {
        fetchAlertTypes();
    }, []);

    useEffect(() => {
        fetchAlerts();
    }, [filterType, filterSeverity, appliedIp]);

    const fetchAlertTypes = async () => {
        try {
            const res = await axios.get('/api/admin/alert-types');
            if (res.data.success && res.data.data.length > 0) {
                setAlertTypes(['ALL', ...res.data.data]);
            }
        } catch {
            // Fallback to common types if API fails
            setAlertTypes(['ALL', 'ML_THREAT', 'ML_DDOS_DETECTED', 'ML_DDOS_PREDICTED', 'ML_THREAT']);
        }
    };

    const fetchAlerts = async () => {
        setLoading(true);
        try {
            const params = new URLSearchParams();
            params.set('limit', '200');
            if (filterType !== 'ALL') params.set('type', filterType);
            if (filterSeverity !== 'ALL') params.set('severity', filterSeverity);
            if (appliedIp) params.set('ip', appliedIp);

            const res = await axios.get(`/api/admin/alerts?${params.toString()}`);
            if (res.data.success) {
                setAlerts(res.data.data);
            }
        } catch (err) {
            console.error(err);
        } finally {
            setLoading(false);
        }
    };

    const handleIpSearch = (e) => {
        e.preventDefault();
        setAppliedIp(filterIp.trim());
    };

    const clearFilters = () => {
        setFilterType('ALL');
        setFilterSeverity('ALL');
        setFilterIp('');
        setAppliedIp('');
    };

    const hasActiveFilters = filterType !== 'ALL' || filterSeverity !== 'ALL' || appliedIp;

    const getSeverityStyle = (sev) => {
        switch (sev) {
            case 'CRITICAL': return 'bg-purple-500/20 text-purple-300 border-purple-500/30';
            case 'HIGH': return 'bg-red-500/20 text-red-300 border-red-500/30';
            case 'MEDIUM': return 'bg-amber-500/20 text-amber-300 border-amber-500/30';
            case 'LOW': return 'bg-green-500/20 text-green-300 border-green-500/30';
            default: return 'bg-gray-500/20 text-gray-300 border-gray-500/30';
        }
    };

    return (
        <div className="space-y-8">
            <div className="flex justify-between items-center">
                <h1 className="text-3xl font-black text-white text-glow">System Alerts</h1>
                <div className="flex items-center gap-3">
                    {hasActiveFilters && (
                        <button
                            onClick={clearFilters}
                            className="px-4 py-2 bg-white/5 hover:bg-white/10 rounded-xl text-sm font-bold text-gray-400 hover:text-white transition-all flex items-center gap-2 border border-white/10"
                        >
                            <X size={14} /> Clear Filters
                        </button>
                    )}
                    <button onClick={fetchAlerts} className="px-6 py-2 bg-gradient-to-r from-blue-600 to-blue-500 hover:from-blue-500 hover:to-blue-400 rounded-xl text-sm font-bold shadow-lg hover:shadow-blue-500/20 transition-all">
                        Refresh
                    </button>
                </div>
            </div>

            {/* Filter Bar */}
            <div className="glass-panel p-5">
                <div className="flex items-center gap-2 mb-4">
                    <Filter size={16} className="text-cyan-400" />
                    <h3 className="text-sm font-bold text-gray-400 uppercase tracking-wider">Filters</h3>
                </div>
                <div className="flex flex-wrap items-end gap-4">
                    {/* Type Filter */}
                    <div className="flex-1 min-w-[180px]">
                        <label className="block text-xs text-gray-500 uppercase tracking-wider mb-2">Alert Type</label>
                        <select
                            value={filterType}
                            onChange={(e) => setFilterType(e.target.value)}
                            className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-500/50 focus:ring-1 focus:ring-cyan-500/30 transition-all appearance-none cursor-pointer"
                        >
                            {alertTypes.map(t => (
                                <option key={t} value={t} className="bg-gray-800">{t}</option>
                            ))}
                        </select>
                    </div>

                    {/* Severity Filter */}
                    <div className="flex-1 min-w-[160px]">
                        <label className="block text-xs text-gray-500 uppercase tracking-wider mb-2">Severity</label>
                        <select
                            value={filterSeverity}
                            onChange={(e) => setFilterSeverity(e.target.value)}
                            className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-2.5 text-sm text-white focus:outline-none focus:border-cyan-500/50 focus:ring-1 focus:ring-cyan-500/30 transition-all appearance-none cursor-pointer"
                        >
                            {SEVERITIES.map(s => (
                                <option key={s} value={s} className="bg-gray-800">{s}</option>
                            ))}
                        </select>
                    </div>

                    {/* IP Filter */}
                    <div className="flex-[2] min-w-[220px]">
                        <label className="block text-xs text-gray-500 uppercase tracking-wider mb-2">IP Address</label>
                        <form onSubmit={handleIpSearch} className="flex gap-2">
                            <div className="relative flex-1">
                                <Search size={16} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
                                <input
                                    type="text"
                                    placeholder="Search source or dest IP..."
                                    value={filterIp}
                                    onChange={(e) => setFilterIp(e.target.value)}
                                    className="w-full bg-white/5 border border-white/10 rounded-xl pl-10 pr-4 py-2.5 text-sm text-white placeholder-gray-600 focus:outline-none focus:border-cyan-500/50 focus:ring-1 focus:ring-cyan-500/30 transition-all"
                                />
                            </div>
                            <button
                                type="submit"
                                className="px-4 py-2.5 bg-cyan-600/20 hover:bg-cyan-600/30 border border-cyan-500/30 rounded-xl text-sm font-bold text-cyan-300 transition-all"
                            >
                                Search
                            </button>
                        </form>
                    </div>
                </div>

                {/* Active Filter Chips */}
                {hasActiveFilters && (
                    <div className="flex flex-wrap gap-2 mt-4 pt-4 border-t border-white/5">
                        {filterType !== 'ALL' && (
                            <FilterChip label={`Type: ${filterType}`} onRemove={() => setFilterType('ALL')} color="blue" />
                        )}
                        {filterSeverity !== 'ALL' && (
                            <FilterChip label={`Severity: ${filterSeverity}`} onRemove={() => setFilterSeverity('ALL')} color="amber" />
                        )}
                        {appliedIp && (
                            <FilterChip label={`IP: ${appliedIp}`} onRemove={() => { setFilterIp(''); setAppliedIp(''); }} color="cyan" />
                        )}
                        <span className="text-xs text-gray-500 self-center ml-2">{alerts.length} results</span>
                    </div>
                )}
            </div>

            {/* Alerts Table */}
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
                                <tr><td colSpan="7" className="p-6 text-center text-gray-400">
                                    <div className="flex items-center justify-center gap-3">
                                        <div className="w-5 h-5 border-2 border-blue-500 border-t-transparent rounded-full animate-spin"></div>
                                        Loading...
                                    </div>
                                </td></tr>
                            ) : alerts.length === 0 ? (
                                <tr><td colSpan="7" className="p-6 text-center text-gray-400">
                                    {hasActiveFilters ? 'No alerts match the current filters' : 'No alerts found'}
                                </td></tr>
                            ) : (
                                alerts.map(alert => (
                                    <tr key={alert.id} className="hover:bg-white/5 transition-colors">
                                        <td className="p-4 text-sm text-gray-400">{alert.created_at ? new Date(alert.created_at).toLocaleString() : '—'}</td>
                                        <td className="p-4">
                                            <span className="px-3 py-1 rounded-full text-xs font-bold bg-blue-500/20 text-blue-300 border border-blue-500/30">{alert.alert_type}</span>
                                        </td>
                                        <td className="p-4">
                                            <span className={`px-3 py-1 rounded-full text-xs font-bold border ${getSeverityStyle(alert.severity)}`}>
                                                {alert.severity}
                                            </span>
                                        </td>
                                        <td className="p-4 text-sm font-mono text-gray-300">{alert.src_ip || '—'}</td>
                                        <td className="p-4 text-sm font-mono text-gray-300">{alert.dst_ip || '—'}</td>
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

function FilterChip({ label, onRemove, color }) {
    const colorMap = {
        blue: 'bg-blue-500/20 text-blue-300 border-blue-500/30',
        amber: 'bg-amber-500/20 text-amber-300 border-amber-500/30',
        cyan: 'bg-cyan-500/20 text-cyan-300 border-cyan-500/30',
    };

    return (
        <span className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-bold border ${colorMap[color] || colorMap.blue}`}>
            {label}
            <button onClick={onRemove} className="hover:text-white transition-colors">
                <X size={12} />
            </button>
        </span>
    );
}
