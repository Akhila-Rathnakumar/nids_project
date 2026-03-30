import { useEffect, useMemo, useState } from 'react';
import axios from 'axios';
import { Bar } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  BarElement,
  Tooltip,
  Legend,
} from 'chart.js';
import { Brain, ChevronDown, ChevronUp, RefreshCcw } from 'lucide-react';

ChartJS.register(CategoryScale, LinearScale, BarElement, Tooltip, Legend);

const featureLabels = {
  'SYN Flag Count': {
    friendly: 'SYN Flood Activity',
    summary: 'Too many connection requests',
  },
  'Flow Packets/s': {
    friendly: 'Packet Rate',
    summary: 'Packet rate unusually high',
  },
  'Flow Duration': {
    friendly: 'Connection Duration',
    summary: 'Connections ending very quickly',
  },
  'Total Fwd Packets': {
    friendly: 'Forward Packet Count',
    summary: 'Large number of packets sent',
  },
  'Flow Bytes/s': {
    friendly: 'Traffic Speed',
    summary: 'Data transfer rate too high',
  },
  'ACK Flag Count': {
    friendly: 'ACK Traffic',
    summary: 'Acknowledgment traffic looked unusual',
  },
  'URG Flag Count': {
    friendly: 'Urgent Packets',
    summary: 'Unexpected urgent packets were seen',
  },
  'Average Packet Size': {
    friendly: 'Packet Size Pattern',
    summary: 'Packet sizes looked abnormal',
  },
};

function getFriendlyLabel(feature) {
  return featureLabels[feature]?.friendly || feature;
}

function getFriendlyReason(feature) {
  return featureLabels[feature]?.summary || `${feature} looked unusual`;
}

function getConfidence(flow) {
  const confidence = Number(flow?.confidence || 0);
  if (confidence > 0) return Math.round(confidence * 100);

  const threatScore = Number(flow?.threat_probability || 0);
  const ddosScore = Number(flow?.ddos_probability || 0);
  return Math.round(Math.max(threatScore, ddosScore) * 100);
}

function pickLatestThreatFlow(flows) {
  return flows.find((flow) => {
    const prediction = String(flow?.prediction || '').toUpperCase();
    return prediction === 'THREAT' || prediction === 'DDOS' || Boolean(flow?.is_ddos);
  }) || null;
}

function buildSimpleReasons(features) {
  return features
    .filter((item) => Number(item.shap_value || 0) > 0)
    .slice(0, 3)
    .map((item) => getFriendlyReason(item.feature));
}

function formatThreatLabel(flow) {
  const prediction = String(flow?.prediction || '').toUpperCase();
  if (prediction === 'DDOS') return 'DDoS Explanation';
  return 'Threat Explanation';
}

function getStatusMessage(flow) {
  if (!flow) return 'No recent threat traffic available yet.';
  return `${flow.src_ip}:${flow.src_port} to ${flow.dst_ip}:${flow.dst_port}`;
}

export default function XAIExplainer() {
  const [latestFlow, setLatestFlow] = useState(null);
  const [explanation, setExplanation] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [autoExplain, setAutoExplain] = useState(false);
  const [showTechnical, setShowTechnical] = useState(false);

  const fetchAndExplainLatestThreat = async () => {
    setLoading(true);
    setError('');

    try {
      const flowsResponse = await axios.get('/api/dashboard/flows');
      if (!flowsResponse.data?.success || !Array.isArray(flowsResponse.data.data)) {
        throw new Error('Could not load recent threat flows');
      }

      const flow = pickLatestThreatFlow(flowsResponse.data.data);
      if (!flow || !flow.features) {
        setLatestFlow(null);
        setExplanation(null);
        throw new Error('No recent THREAT or DDOS flow found');
      }

      setLatestFlow(flow);

      const explainResponse = await axios.post('/api/explain', { features: flow.features });
      if (!explainResponse.data?.success) {
        throw new Error(explainResponse.data?.error || 'Explanation failed');
      }

      setExplanation(explainResponse.data.data || null);
    } catch (requestError) {
      setError(requestError?.response?.data?.error || requestError.message || 'Unable to explain latest threat');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchAndExplainLatestThreat();
  }, []);

  useEffect(() => {
    if (!autoExplain) return undefined;
    const interval = setInterval(fetchAndExplainLatestThreat, 5000);
    return () => clearInterval(interval);
  }, [autoExplain]);

  const topFive = useMemo(() => {
    const list = Array.isArray(explanation?.top_features) ? explanation.top_features : [];
    return list.slice(0, 5);
  }, [explanation]);

  const allFeatures = Array.isArray(explanation?.all_features) ? explanation.all_features : [];
  const simpleReasons = buildSimpleReasons(topFive);
  const confidence = getConfidence(latestFlow);

  const chartData = {
    labels: topFive.map((item) => getFriendlyLabel(item.feature)),
    datasets: [
      {
        label: 'Feature impact',
        data: topFive.map((item) => Number(item.shap_value || 0)),
        backgroundColor: topFive.map((item) =>
          Number(item.shap_value || 0) >= 0 ? 'rgba(239, 68, 68, 0.75)' : 'rgba(34, 197, 94, 0.75)'
        ),
        borderColor: topFive.map((item) => (Number(item.shap_value || 0) >= 0 ? '#ef4444' : '#22c55e')),
        borderWidth: 1,
        borderRadius: 8,
      },
    ],
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
        <div>
          <h1 className="text-3xl font-black text-white text-glow">AI Explainer</h1>
          <p className="mt-2 text-gray-400">Understand why the AI flagged the latest threat in plain language.</p>
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={fetchAndExplainLatestThreat}
            disabled={loading}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-gradient-to-r from-red-600 to-red-500 hover:from-red-500 hover:to-red-400 disabled:opacity-60 text-sm font-bold"
          >
            <RefreshCcw size={15} />
            <span>{loading ? 'Explaining...' : 'Explain Last Threat'}</span>
          </button>

          <label className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl border border-white/10 bg-white/5 text-sm text-gray-200">
            <input
              type="checkbox"
              checked={autoExplain}
              onChange={(event) => setAutoExplain(event.target.checked)}
              className="accent-cyan-400"
            />
            <span>Auto-explain</span>
          </label>
        </div>
      </div>

      <div className="glass-panel p-5 border border-white/10">
        <div className="flex items-center gap-3">
          <div className="p-3 rounded-2xl bg-red-500/15 border border-red-500/20">
            <Brain size={20} className="text-red-300" />
          </div>
          <div>
            <p className="text-xs font-bold uppercase tracking-wider text-gray-500">Latest Threat Flow</p>
            <p className="text-white font-semibold">{getStatusMessage(latestFlow)}</p>
          </div>
        </div>
      </div>

      {error && (
        <div className="glass-panel p-5 border border-red-500/20">
          <p className="text-red-300 text-sm">{error}</p>
        </div>
      )}

      {explanation && latestFlow && (
        <>
          <div className="glass-panel p-6 border border-red-500/20">
            <p className="text-xs font-bold uppercase tracking-wider text-red-200/80">{formatThreatLabel(latestFlow)}</p>
            <h2 className="mt-3 text-2xl font-black text-white">This traffic was flagged because:</h2>

            <div className="mt-5 space-y-3">
              {simpleReasons.length === 0 ? (
                <div className="bg-white/5 border border-white/10 rounded-xl px-4 py-3 text-gray-300">
                  No simple explanation is available for this threat yet.
                </div>
              ) : (
                simpleReasons.map((reason) => (
                  <div key={reason} className="flex items-start gap-3 bg-white/5 border border-white/10 rounded-xl px-4 py-3">
                    <span className="text-red-300 mt-0.5">•</span>
                    <span className="text-gray-200">{reason}</span>
                  </div>
                ))
              )}
            </div>

            <div className="mt-6 grid grid-cols-1 md:grid-cols-3 gap-4">
              <MetricCard label="Confidence" value={`${confidence}%`} tone="text-red-300" />
              <MetricCard
                label="Attack Type"
                value={String(latestFlow.threat_type || latestFlow.prediction || 'Threat').replace(/_/g, ' ')}
                tone="text-white"
              />
              <MetricCard label="AI Summary" value={explanation.summary || 'Threat indicators were detected'} tone="text-gray-200" />
            </div>
          </div>

          <div className="glass-panel p-6">
            <div className="flex items-center justify-between gap-3 mb-5">
              <div>
                <h2 className="text-xl font-bold text-white">Feature Impact on Decision</h2>
                <p className="text-sm text-gray-400">Red pushed the decision toward attack. Green pushed toward normal.</p>
              </div>
            </div>

            <div className="h-[340px]">
              <Bar
                data={chartData}
                options={{
                  indexAxis: 'y',
                  responsive: true,
                  maintainAspectRatio: false,
                  plugins: {
                    legend: { display: false },
                  },
                  scales: {
                    x: {
                      ticks: { color: '#94a3b8' },
                      grid: { color: 'rgba(148, 163, 184, 0.12)' },
                    },
                    y: {
                      ticks: { color: '#e2e8f0' },
                      grid: { color: 'rgba(148, 163, 184, 0.08)' },
                    },
                  },
                }}
              />
            </div>
          </div>

          <div className="glass-panel overflow-hidden">
            <button
              onClick={() => setShowTechnical((current) => !current)}
              className="w-full flex items-center justify-between px-6 py-5 text-left hover:bg-white/5"
            >
              <div>
                <h2 className="text-lg font-bold text-white">Show Technical Details</h2>
                <p className="text-sm text-gray-400">Expand only if you need raw values and SHAP scores.</p>
              </div>
              {showTechnical ? <ChevronUp size={18} className="text-gray-300" /> : <ChevronDown size={18} className="text-gray-300" />}
            </button>

            {showTechnical && (
              <div className="border-t border-white/10">
                <div className="overflow-x-auto max-h-[420px]">
                  <table className="w-full text-left">
                    <thead className="bg-white/5 border-b border-white/10 text-gray-300 sticky top-0">
                      <tr>
                        <th className="p-3 text-xs font-bold uppercase tracking-wider">Feature</th>
                        <th className="p-3 text-xs font-bold uppercase tracking-wider">User Label</th>
                        <th className="p-3 text-xs font-bold uppercase tracking-wider">Raw Value</th>
                        <th className="p-3 text-xs font-bold uppercase tracking-wider">SHAP Value</th>
                        <th className="p-3 text-xs font-bold uppercase tracking-wider">Direction</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/5">
                      {allFeatures.map((item) => (
                        <tr key={item.feature} className="hover:bg-white/5">
                          <td className="p-3 text-sm text-white">{item.feature}</td>
                          <td className="p-3 text-sm text-gray-300">{getFriendlyLabel(item.feature)}</td>
                          <td className="p-3 text-sm font-mono text-gray-300">{Number(item.value || 0).toFixed(4)}</td>
                          <td className={`p-3 text-sm font-mono ${Number(item.shap_value || 0) >= 0 ? 'text-red-300' : 'text-green-300'}`}>
                            {Number(item.shap_value || 0).toFixed(6)}
                          </td>
                          <td className="p-3">
                            <span
                              className={`px-2.5 py-1 rounded-full text-xs font-bold border ${
                                item.direction === 'attack'
                                  ? 'bg-red-500/20 text-red-300 border-red-500/40'
                                  : 'bg-green-500/20 text-green-300 border-green-500/40'
                              }`}
                            >
                              {String(item.direction || '').toUpperCase()}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}

function MetricCard({ label, value, tone }) {
  return (
    <div className="bg-white/5 border border-white/10 rounded-xl p-4">
      <p className="text-xs font-bold uppercase tracking-wider text-gray-500">{label}</p>
      <p className={`mt-2 text-lg font-bold ${tone}`}>{value}</p>
    </div>
  );
}
