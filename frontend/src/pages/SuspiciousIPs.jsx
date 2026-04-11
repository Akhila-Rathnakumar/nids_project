import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import axios from 'axios';
import { Line } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  Filler,
  Tooltip,
  Legend,
} from 'chart.js';
import { Ban, Eye, Search, ShieldCheck, ShieldX, StickyNote, X } from 'lucide-react';

ChartJS.register(CategoryScale, LinearScale, PointElement, LineElement, Filler, Tooltip, Legend);

const RISK_LEVELS = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const riskUi = {
  CRITICAL: {
    label: 'Critical',
    icon: '🔴',
    badge: 'bg-red-500/20 text-red-300 border-red-500/40',
    bar: 'bg-red-500',
  },
  HIGH: {
    label: 'High',
    icon: '🟠',
    badge: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    bar: 'bg-orange-500',
  },
  MEDIUM: {
    label: 'Medium',
    icon: '🟡',
    badge: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
    bar: 'bg-amber-500',
  },
  LOW: {
    label: 'Low',
    icon: '🟢',
    badge: 'bg-green-500/20 text-green-300 border-green-500/40',
    bar: 'bg-green-500',
  },
};

const featureReasonMap = {
  'SYN Flag Count': 'High SYN packet activity',
  'Flow Packets/s': 'Extremely high packet rate',
  'Flow Duration': 'Connections ending very quickly',
  'Total Fwd Packets': 'Large number of packets sent',
  'Flow Bytes/s': 'Traffic speed far above normal',
  'ACK Flag Count': 'Abnormal acknowledgment traffic',
  'URG Flag Count': 'Unexpected urgent packet activity',
  'Average Packet Size': 'Unusual packet sizing pattern',
  'Fwd Packet Length Mean': 'Forward packet sizes looked abnormal',
  'Bwd Packet Length Mean': 'Response packet sizes looked abnormal',
};

function parseAttackTypes(value) {
  let arr = [];
  if (Array.isArray(value)) {
    arr = value;
  } else if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value);
      arr = Array.isArray(parsed) ? parsed : [];
    } catch {
      arr = [];
    }
  }

  const filtered = arr.filter(t => {
    if (!t) return false;
    const lower = String(t).toLowerCase();
    return !lower.includes('normal') && !lower.includes('fallback') && String(t).trim() !== '';
  });

  return [...new Set(filtered)];
}

function formatTimestamp(value) {
  if (!value) return '--';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString();
}

function formatRelativeTime(value) {
  if (!value) return '--';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);

  const diffMs = Date.now() - date.getTime();
  const diffSeconds = Math.max(1, Math.floor(diffMs / 1000));
  if (diffSeconds < 60) return `${diffSeconds}s ago`;

  const diffMinutes = Math.floor(diffSeconds / 60);
  if (diffMinutes < 60) return `${diffMinutes}m ago`;

  const diffHours = Math.floor(diffMinutes / 60);
  if (diffHours < 24) return `${diffHours}h ago`;

  const diffDays = Math.floor(diffHours / 24);
  return `${diffDays}d ago`;
}

function clampPercent(value) {
  return Math.max(0, Math.min(100, Math.round(Number(value || 0) * 100)));
}

function getRiskMeta(level) {
  return riskUi[String(level || 'LOW').toUpperCase()] || riskUi.LOW;
}

function sortRows(rows, sortBy) {
  const copy = [...rows];
  copy.sort((a, b) => {
    const aTime = new Date(a.last_seen || a.first_seen || 0).getTime();
    const bTime = new Date(b.last_seen || b.first_seen || 0).getTime();
    if (sortBy === 'oldest') return aTime - bTime;
    return bTime - aTime;
  });
  return copy;
}

function getThreatSummaryBullets(summary, fallbackTypes) {
  const reasons = [];
  const text = String(summary || '');

  Object.entries(featureReasonMap).forEach(([feature, label]) => {
    if (text.toLowerCase().includes(feature.toLowerCase())) {
      reasons.push(label);
    }
  });

  if (reasons.length === 0) {
    fallbackTypes.slice(0, 3).forEach((type) => {
      reasons.push(`${String(type).replace(/_/g, ' ')} behavior detected`);
    });
  }

  if (reasons.length === 0 && text) {
    reasons.push(text);
  }

  return reasons.slice(0, 3);
}

function saveLocalNote(ipAddress, note) {
  const raw = localStorage.getItem('watchlist_notes');
  const current = raw ? JSON.parse(raw) : {};
  current[ipAddress] = note;
  localStorage.setItem('watchlist_notes', JSON.stringify(current));
}

function getLocalNote(ipAddress) {
  const raw = localStorage.getItem('watchlist_notes');
  if (!raw) return '';
  try {
    const current = JSON.parse(raw);
    return current[ipAddress] || '';
  } catch {
    return '';
  }
}

function SummaryCard({ title, value, subtitle, accent }) {
  return (
    <div className={`glass-panel p-5 border-l-4 ${accent}`}>
      <p className="text-xs font-bold uppercase tracking-wider text-gray-400">{title}</p>
      <p className="mt-2 text-3xl font-black text-white">{Number(value || 0).toLocaleString()}</p>
      <p className="mt-2 text-sm text-gray-500">{subtitle}</p>
    </div>
  );
}

export default function SuspiciousIPs() {
  const [rows, setRows] = useState([]);
  const [summary, setSummary] = useState({});
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [sortBy, setSortBy] = useState('latest');
  const [panelIp, setPanelIp] = useState(null);
  const [panelData, setPanelData] = useState(null);
  const [panelLoading, setPanelLoading] = useState(false);
  const [busyIp, setBusyIp] = useState('');

  const fetchWatchlist = async () => {
    try {
      const params = new URLSearchParams();
      params.set('limit', '200');
      if (riskFilter !== 'ALL') params.set('risk_level', riskFilter);

      const response = await axios.get(`/api/suspicious-ips?${params.toString()}`, {
        withCredentials: true,
      });

      if (response.data?.success) {
        setRows(response.data.data || []);
        setSummary(response.data.summary || {});
      }
    } catch (error) {
      console.error('Failed to fetch watchlist:', error);
    } finally {
      setLoading(false);
    }
  };

  const openPanel = async (ipAddress) => {
    setPanelIp(ipAddress);
    setPanelData(null);
    setPanelLoading(true);

    try {
      const response = await axios.get(`/api/suspicious-ips/${encodeURIComponent(ipAddress)}`, {
        withCredentials: true,
      });

      if (response.data?.success) {
        setPanelData(response.data.data || { ip_info: null, history: [] });
      }
    } catch (error) {
      console.error('Failed to fetch IP details:', error);
    } finally {
      setPanelLoading(false);
    }
  };

  useEffect(() => {
    setLoading(true);
    fetchWatchlist();
    const interval = setInterval(fetchWatchlist, 10000);
    return () => clearInterval(interval);
  }, [riskFilter]);

  const visibleRows = useMemo(() => {
    const query = search.trim().toLowerCase();
    const filtered = query
      ? rows.filter((row) => String(row.ip_address || '').toLowerCase().includes(query))
      : rows;
    return sortRows(filtered, sortBy);
  }, [rows, search, sortBy]);

  const updateBlockState = async (ipAddress, shouldBlock, noteText = '') => {
    setBusyIp(ipAddress);

    try {
      const endpoint = shouldBlock
        ? `/api/suspicious-ips/${encodeURIComponent(ipAddress)}/block`
        : `/api/suspicious-ips/${encodeURIComponent(ipAddress)}/unblock`;

      const payload = shouldBlock ? { notes: noteText || 'Blocked by administrator' } : {};
      await axios.post(endpoint, payload, { withCredentials: true });
      await fetchWatchlist();

      if (panelIp === ipAddress) {
        await openPanel(ipAddress);
      }
    } catch (error) {
      console.error('Failed to change block state:', error);
    } finally {
      setBusyIp('');
    }
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-black text-white text-glow">Security Watchlist</h1>
          <p className="mt-2 text-gray-400">Monitor IP addresses that showed suspicious behavior</p>
        </div>
        <button
          onClick={fetchWatchlist}
          className="px-5 py-2 rounded-xl bg-gradient-to-r from-blue-600 to-blue-500 hover:from-blue-500 hover:to-blue-400 text-sm font-bold"
        >
          Refresh Watchlist
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-5">
        <SummaryCard
          title="Total Suspicious IPs"
          value={summary.total ?? rows.length}
          subtitle="IPs under watch"
          accent="border-red-500"
        />
        <SummaryCard
          title="Critical Threats"
          value={summary.critical ?? 0}
          subtitle="Immediate analyst attention"
          accent="border-red-700"
        />
        <SummaryCard
          title="High Risk IPs"
          value={summary.high ?? 0}
          subtitle="Escalated but not critical"
          accent="border-orange-500"
        />
        <SummaryCard
          title="Blocked IPs"
          value={summary.blocked ?? 0}
          subtitle="Containment already applied"
          accent="border-purple-500"
        />
      </div>

      <div className="glass-panel p-5">
        <div className="grid grid-cols-1 xl:grid-cols-[1.2fr_0.9fr_0.8fr] gap-4">
          <label className="relative block">
            <Search size={16} className="absolute left-4 top-1/2 -translate-y-1/2 text-gray-500" />
            <input
              type="text"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search by IP"
              className="w-full bg-white/5 border border-white/10 rounded-xl pl-11 pr-4 py-3 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-cyan-500/40"
            />
          </label>

          <select
            value={riskFilter}
            onChange={(event) => setRiskFilter(event.target.value)}
            className="bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-sm text-white focus:outline-none focus:border-cyan-500/40"
          >
            {RISK_LEVELS.map((level) => (
              <option key={level} value={level} className="bg-slate-900">
                {level === 'ALL' ? 'Filter by risk level' : `${getRiskMeta(level).icon} ${getRiskMeta(level).label}`}
              </option>
            ))}
          </select>

          <select
            value={sortBy}
            onChange={(event) => setSortBy(event.target.value)}
            className="bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-sm text-white focus:outline-none focus:border-cyan-500/40"
          >
            <option value="latest" className="bg-slate-900">Sort by latest activity</option>
            <option value="oldest" className="bg-slate-900">Sort by oldest activity</option>
          </select>
        </div>
      </div>

      <div className="glass-panel overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left">
            <thead className="bg-white/5 border-b border-white/10 text-gray-300">
              <tr>
                <th className="p-4 text-xs font-bold uppercase tracking-wider">IP Address</th>
                <th className="p-4 text-xs font-bold uppercase tracking-wider">Risk Level</th>
                <th className="p-4 text-xs font-bold uppercase tracking-wider">Last Activity</th>
                <th className="p-4 text-xs font-bold uppercase tracking-wider">Threats Detected</th>
                <th className="p-4 text-xs font-bold uppercase tracking-wider">Highest Threat Score</th>
                <th className="p-4 text-xs font-bold uppercase tracking-wider">Status</th>
                <th className="p-4 text-xs font-bold uppercase tracking-wider">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/5">
              {loading ? (
                <tr>
                  <td colSpan="7" className="p-6 text-center text-gray-400">Loading watchlist...</td>
                </tr>
              ) : visibleRows.length === 0 ? (
                <tr>
                  <td colSpan="7" className="p-6 text-center text-gray-400">No suspicious IPs found</td>
                </tr>
              ) : (
                visibleRows.map((row) => {
                  const risk = getRiskMeta(row.risk_level);
                  const threatTypes = parseAttackTypes(row.attack_types);
                  const blocked = Boolean(row.is_blocked);

                  return (
                    <tr key={row.ip_address} className="hover:bg-white/5">
                      <td className="p-4">
                        <p className="font-mono text-white font-semibold">{row.ip_address}</p>
                      </td>
                      <td className="p-4">
                        <span className={`inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold border ${risk.badge}`}>
                          <span>{risk.icon}</span>
                          <span>{risk.label.toUpperCase()}</span>
                        </span>
                      </td>
                      <td className="p-4">
                        <p className="text-sm text-white">{formatRelativeTime(row.last_seen)}</p>
                        <p className="text-xs text-gray-500">{formatTimestamp(row.last_seen)}</p>
                      </td>
                      <td className="p-4">
                        <div className="flex flex-wrap gap-2">
                          {threatTypes.length === 0 ? (
                            <span className="text-xs text-gray-500">No threat labels</span>
                          ) : (
                            threatTypes.map((type) => (
                              <span
                                key={`${row.ip_address}-${type}`}
                                className="px-2.5 py-1 rounded-full text-xs font-medium bg-white/10 text-gray-200 border border-white/10"
                              >
                                {String(type).replace(/_/g, ' ')}
                              </span>
                            ))
                          )}
                        </div>
                      </td>
                      <td className="p-4 min-w-[180px]">
                        <div className="flex items-center gap-3">
                          <div className="h-2.5 w-full bg-white/10 rounded-full overflow-hidden">
                            <div
                              className={`h-full ${risk.bar}`}
                              style={{ width: `${clampPercent(row.max_threat_score)}%` }}
                            />
                          </div>
                          <span className="text-xs font-mono text-gray-300">{Number(row.max_threat_score || 0).toFixed(2)}</span>
                        </div>
                      </td>
                      <td className="p-4">
                        {blocked ? (
                          <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold border bg-purple-500/20 text-purple-300 border-purple-500/40">
                            <span>🚫</span>
                            <span>Blocked</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold border bg-cyan-500/15 text-cyan-300 border-cyan-500/30">
                            <span>Active</span>
                          </span>
                        )}
                      </td>
                      <td className="p-4">
                        <div className="flex flex-wrap gap-2">
                          <button
                            onClick={() => openPanel(row.ip_address)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/30"
                          >
                            <Eye size={14} />
                            <span>View</span>
                          </button>
                          {blocked ? (
                            <button
                              onClick={() => updateBlockState(row.ip_address, false)}
                              disabled={busyIp === row.ip_address}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold bg-green-500/20 text-green-300 border border-green-500/30 hover:bg-green-500/30 disabled:opacity-60"
                            >
                              <ShieldCheck size={14} />
                              <span>Unblock</span>
                            </button>
                          ) : (
                            <button
                              onClick={() => updateBlockState(row.ip_address, true)}
                              disabled={busyIp === row.ip_address}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-bold bg-red-500/20 text-red-300 border border-red-500/30 hover:bg-red-500/30 disabled:opacity-60"
                            >
                              <Ban size={14} />
                              <span>Block</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      <WatchlistSidePanel
        ipAddress={panelIp}
        detail={panelData}
        loading={panelLoading}
        busyIp={busyIp}
        onClose={() => {
          setPanelIp(null);
          setPanelData(null);
        }}
        onBlock={updateBlockState}
      />
    </div>
  );
}

function WatchlistSidePanel({ ipAddress, detail, loading, busyIp, onClose, onBlock }) {
  const ipInfo = detail?.ip_info || null;
  const history = Array.isArray(detail?.history) ? detail.history : [];
  const [noteDraft, setNoteDraft] = useState('');
  const risk = getRiskMeta(ipInfo?.risk_level);
  const threatTypes = parseAttackTypes(ipInfo?.attack_types);
  const latestAlert = history[0] || null;
  const explanationBullets = getThreatSummaryBullets(latestAlert?.shap_summary, threatTypes);
  const panelCardClass = 'rounded-2xl border border-white/10 bg-slate-900/85 p-5 shadow-lg shadow-black/20';

  useEffect(() => {
    if (!ipAddress) return;
    const initialNote = ipInfo?.notes || getLocalNote(ipAddress);
    setNoteDraft(initialNote);
  }, [ipAddress, ipInfo]);

  if (!ipAddress) return null;

  const lineData = {
    labels: history.slice().reverse().map((entry) => formatRelativeTime(entry.timestamp)),
    datasets: [
      {
        label: 'Threat score',
        data: history.slice().reverse().map((entry) => Number(entry.threat_score || 0)),
        borderColor: '#ef4444',
        backgroundColor: 'rgba(239, 68, 68, 0.12)',
        fill: true,
        tension: 0.35,
      },
    ],
  };

  const noteStatusText = ipInfo?.is_blocked
    ? 'Notes are saved to the watchlist when this IP is blocked.'
    : 'Notes entered here stay local until the IP is blocked.';

  return (
    <div className="fixed inset-0 z-50 pointer-events-none">
      <div className="absolute inset-0 bg-black/80 backdrop-blur-sm pointer-events-auto" onClick={onClose} />
      <aside className="absolute right-0 top-0 h-full w-full max-w-2xl bg-slate-950/96 border-l border-white/10 p-6 overflow-y-auto pointer-events-auto text-white shadow-2xl shadow-black/50 backdrop-blur-xl">
        <div className="flex items-start justify-between gap-4 mb-6">
          <div>
            <p className="text-xs font-bold uppercase tracking-wider text-cyan-300">IP Detail View</p>
            <h2 className="mt-2 text-2xl font-black text-white">{ipAddress}</h2>
            <p className="mt-2 text-gray-400">Investigate recent activity and choose the next action.</p>
          </div>
          <button onClick={onClose} className="p-2 rounded-lg hover:bg-white/10">
            <X size={18} className="text-gray-300" />
          </button>
        </div>

        {loading ? (
          <div className="text-gray-400">Loading IP activity...</div>
        ) : (
          <>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 mb-6">
              <OverviewCard label="Risk Level">
                <span className={`inline-flex items-center gap-2 px-3 py-1 rounded-full text-xs font-bold border ${risk.badge}`}>
                  <span>{risk.icon}</span>
                  <span>{risk.label.toUpperCase()}</span>
                </span>
              </OverviewCard>
              <OverviewCard label="Status">
                {ipInfo?.is_blocked ? 'Blocked' : 'Active'}
              </OverviewCard>
              <OverviewCard label="First Seen">{formatTimestamp(ipInfo?.first_seen)}</OverviewCard>
              <OverviewCard label="Last Seen">{formatTimestamp(ipInfo?.last_seen)}</OverviewCard>
              <OverviewCard label="Total Alerts">{Number(ipInfo?.total_alerts || 0).toLocaleString()}</OverviewCard>
              <OverviewCard label="Highest Threat Score">{Number(ipInfo?.max_threat_score || 0).toFixed(2)}</OverviewCard>
            </div>

            <div className={`${panelCardClass} mb-6`}>
              <div className="flex items-center justify-between gap-3 mb-4">
                <div>
                  <h3 className="text-lg font-bold text-white">AI Explanation for Latest Alert</h3>
                  <p className="text-sm text-gray-400">Most recent threat was flagged because of:</p>
                </div>
                <Link
                  to="/app/explainer"
                  className="px-4 py-2 rounded-xl text-sm font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/30"
                >
                  View Full Explanation
                </Link>
              </div>

              <div className="space-y-3">
                {explanationBullets.length === 0 ? (
                  <p className="text-gray-400">No AI explanation summary available yet.</p>
                ) : (
                  explanationBullets.map((reason) => (
                    <div key={reason} className="flex items-start gap-3 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
                      <span className="text-red-300 mt-0.5">•</span>
                      <span className="text-gray-200">{reason}</span>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className={`${panelCardClass} mb-6`}>
              <h3 className="text-lg font-bold text-white mb-4">Activity Timeline</h3>
              <div className="space-y-3 max-h-[240px] overflow-y-auto custom-scrollbar pr-1">
                {history.length === 0 ? (
                  <p className="text-gray-400">No history available for this IP.</p>
                ) : (
                  history.map((entry) => (
                    <div key={entry.id} className="flex items-start justify-between gap-4 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
                      <div>
                        <p className="text-sm font-semibold text-white">{formatTimestamp(entry.timestamp)}</p>
                        <p className="text-sm text-gray-300">{String(entry.alert_type || 'Suspicious Traffic').replace(/_/g, ' ')}</p>
                        <p className="text-xs text-gray-500">
                          {entry.dst_ip || '--'}:{entry.dst_port ?? '--'} {entry.protocol ? `(${entry.protocol})` : ''}
                        </p>
                      </div>
                      <div className="text-right">
                        <p className="text-xs font-bold uppercase tracking-wider text-gray-500">Score</p>
                        <p className="text-sm font-mono text-red-300">{Number(entry.threat_score || 0).toFixed(2)}</p>
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className={`${panelCardClass} mb-6`}>
              <h3 className="text-lg font-bold text-white mb-4">Threat Trend</h3>
              <div className="h-56">
                <Line
                  data={lineData}
                  options={{
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                      legend: { display: false },
                    },
                    scales: {
                      x: {
                        ticks: { color: '#94a3b8' },
                        grid: { color: 'rgba(148, 163, 184, 0.08)' },
                      },
                      y: {
                        min: 0,
                        max: 1,
                        ticks: { color: '#94a3b8' },
                        grid: { color: 'rgba(148, 163, 184, 0.12)' },
                      },
                    },
                  }}
                />
              </div>
            </div>

            <div className={`${panelCardClass} mb-6`}>
              <h3 className="text-lg font-bold text-white mb-4">Threat Labels</h3>
              <div className="flex flex-wrap gap-2">
                {threatTypes.length === 0 ? (
                  <p className="text-gray-400">No labels recorded.</p>
                ) : (
                  threatTypes.map((type) => (
                    <span
                      key={`panel-${type}`}
                      className="px-3 py-1.5 rounded-full text-xs font-medium bg-white/10 text-gray-200 border border-white/10"
                    >
                      {String(type).replace(/_/g, ' ')}
                    </span>
                  ))
                )}
              </div>
            </div>

            <div className={panelCardClass}>
              <div className="flex items-center gap-2 mb-4">
                <StickyNote size={16} className="text-cyan-300" />
                <h3 className="text-lg font-bold text-white">Add Notes</h3>
              </div>
              <textarea
                value={noteDraft}
                onChange={(event) => {
                  const nextValue = event.target.value;
                  setNoteDraft(nextValue);
                  saveLocalNote(ipAddress, nextValue);
                }}
                rows={4}
                placeholder="Add context for other analysts..."
                className="w-full bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-sm text-white placeholder-gray-500 focus:outline-none focus:border-cyan-500/40"
              />
              <p className="mt-2 text-xs text-gray-500">{noteStatusText}</p>

              <div className="mt-4 flex flex-wrap gap-3">
                {ipInfo?.is_blocked ? (
                  <>
                    <button
                      onClick={() => onBlock(ipAddress, true, noteDraft)}
                      disabled={busyIp === ipAddress}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-bold bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/30 disabled:opacity-60"
                    >
                      <StickyNote size={15} />
                      <span>Save Notes</span>
                    </button>
                    <button
                      onClick={() => onBlock(ipAddress, false)}
                      disabled={busyIp === ipAddress}
                      className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-bold bg-green-500/20 text-green-300 border border-green-500/30 hover:bg-green-500/30 disabled:opacity-60"
                    >
                      <ShieldX size={15} />
                      <span>Unblock IP</span>
                    </button>
                  </>
                ) : (
                  <button
                    onClick={() => onBlock(ipAddress, true, noteDraft)}
                    disabled={busyIp === ipAddress}
                    className="inline-flex items-center gap-2 px-4 py-2 rounded-xl text-sm font-bold bg-red-500/20 text-red-300 border border-red-500/30 hover:bg-red-500/30 disabled:opacity-60"
                  >
                    <Ban size={15} />
                    <span>Block IP</span>
                  </button>
                )}
              </div>
            </div>
          </>
        )}
      </aside>
    </div>
  );
}

function OverviewCard({ label, children }) {
  return (
    <div className="bg-white/5 border border-white/10 rounded-xl p-4">
      <p className="text-xs font-bold uppercase tracking-wider text-gray-500 mb-2">{label}</p>
      <div className="text-sm text-white font-medium">{children}</div>
    </div>
  );
}
