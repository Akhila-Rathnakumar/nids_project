import { useEffect, useRef } from 'react';
import { Link } from 'react-router-dom';
import {
    Shield, Activity, Lock, ArrowRight, Zap, Eye, Server,
    Brain, AlertTriangle, BarChart2, Mail, RefreshCw,
    ChevronRight, Terminal, Layers, Cpu, Database, Globe,
    CheckCircle, GitBranch, TrendingUp, Radio
} from 'lucide-react';

/* ─────────────── Scroll-reveal hook ─────────────── */
function useScrollReveal() {
    useEffect(() => {
        const els = document.querySelectorAll('.reveal');
        const io = new IntersectionObserver((entries) => {
            entries.forEach(e => {
                if (e.isIntersecting) {
                    e.target.classList.add('revealed');
                    io.unobserve(e.target);
                }
            });
        }, { threshold: 0.12 });
        els.forEach(el => io.observe(el));
        return () => io.disconnect();
    }, []);
}

export default function Home() {
    useScrollReveal();
    return (
        <div className="min-h-screen text-white font-sans selection:bg-blue-500/40 selection:text-white overflow-x-hidden">
            <style>{`
                /* ── Scroll-reveal ── */
                .reveal { opacity:0; transform:translateY(32px); transition: opacity .6s ease, transform .6s ease; }
                .reveal.revealed { opacity:1; transform:none; }
                .reveal-left { opacity:0; transform:translateX(-32px); transition: opacity .6s ease, transform .6s ease; }
                .reveal-left.revealed { opacity:1; transform:none; }
                .reveal-right { opacity:0; transform:translateX(32px); transition: opacity .6s ease, transform .6s ease; }
                .reveal-right.revealed { opacity:1; transform:none; }

                /* ── Grid bg ── */
                .grid-bg {
                    background-image:
                        linear-gradient(rgba(56,189,248,.04) 1px, transparent 1px),
                        linear-gradient(90deg, rgba(56,189,248,.04) 1px, transparent 1px);
                    background-size: 60px 60px;
                }

                /* ── Glow orb ── */
                .orb { position:absolute; border-radius:50%; filter:blur(90px); pointer-events:none; }

                /* ── Gradient text ── */
                .grad-text { background: linear-gradient(135deg,#38bdf8 0%,#818cf8 50%,#34d399 100%); -webkit-background-clip:text; -webkit-text-fill-color:transparent; background-clip:text; }
                .grad-text-blue { background: linear-gradient(135deg,#38bdf8,#818cf8); -webkit-background-clip:text; -webkit-text-fill-color:transparent; background-clip:text; }

                /* ── Glass ── */
                .g-card { background:rgba(255,255,255,.04); border:1px solid rgba(255,255,255,.08); border-radius:1.25rem; backdrop-filter:blur(16px); }
                .g-card:hover { background:rgba(255,255,255,.07); border-color:rgba(56,189,248,.25); }

                /* ── Pipeline connector ── */
                .pipe-line { flex:1; height:2px; background:linear-gradient(90deg,#38bdf8,#818cf8); opacity:.4; }

                /* ── Badge ── */
                .badge { display:inline-flex; align-items:center; gap:.4rem; padding:.25rem .8rem; border-radius:9999px; font-size:.75rem; font-weight:600; letter-spacing:.06em; text-transform:uppercase; }
                .badge-blue { background:rgba(56,189,248,.12); border:1px solid rgba(56,189,248,.3); color:#38bdf8; }
                .badge-green { background:rgba(52,211,153,.12); border:1px solid rgba(52,211,153,.3); color:#34d399; }
                .badge-purple { background:rgba(129,140,248,.12); border:1px solid rgba(129,140,248,.3); color:#818cf8; }

                /* ── CTA buttons ── */
                .btn-primary { display:inline-flex; align-items:center; gap:.5rem; padding:.85rem 2rem; background:linear-gradient(135deg,#2563eb,#4f46e5); border-radius:.875rem; font-weight:700; font-size:1rem; transition:all .25s; box-shadow:0 0 24px rgba(37,99,235,.35); }
                .btn-primary:hover { transform:translateY(-2px); box-shadow:0 0 36px rgba(37,99,235,.55); }
                .btn-outline { display:inline-flex; align-items:center; gap:.5rem; padding:.85rem 2rem; background:rgba(255,255,255,.05); border:1px solid rgba(255,255,255,.15); border-radius:.875rem; font-weight:700; font-size:1rem; transition:all .25s; }
                .btn-outline:hover { background:rgba(255,255,255,.1); border-color:rgba(56,189,248,.5); transform:translateY(-2px); }

                /* ── Stat number ── */
                .stat-num { font-size:2.75rem; font-weight:900; line-height:1; }

                /* ── Mock dashboard ── */
                .mock-bar { border-radius:.5rem; transition:all .3s; }
                @keyframes scanline { 0%{top:0} 100%{top:100%} }
                .scanline { animation: scanline 3s linear infinite; opacity:.04; pointer-events:none; }

                /* ── Layer step ── */
                .layer-num { width:2.5rem; height:2.5rem; border-radius:50%; display:flex; align-items:center; justify-content:center; font-weight:900; font-size:.9rem; }
            `}</style>

            {/* ═══════════════ NAVBAR ═══════════════ */}
            <nav className="sticky top-0 z-50 border-b border-white/5 backdrop-blur-xl bg-black/30">
                <div className="max-w-7xl mx-auto px-6 py-4 flex justify-between items-center">
                    <div className="flex items-center space-x-3">
                        <img src="/logo.png" alt="IntrusionX" className="h-9 w-auto object-contain" />
                        <span className="text-xl font-black tracking-tight grad-text-blue">IntrusionX</span>
                    </div>
                    <div className="hidden md:flex items-center space-x-8 text-sm font-medium text-gray-400">
                        <a href="#problem" className="hover:text-white transition-colors">Problem</a>
                        <a href="#solution" className="hover:text-white transition-colors">Solution</a>
                        <a href="#features" className="hover:text-white transition-colors">Features</a>
                        <a href="#ml" className="hover:text-white transition-colors">ML Engine</a>
                        <a href="#stack" className="hover:text-white transition-colors">Stack</a>
                    </div>
                    <Link to="/login" className="btn-primary text-white text-sm py-2.5 px-5">
                        Admin Panel <ArrowRight size={16} />
                    </Link>
                </div>
            </nav>

            {/* ═══════════════ HERO ═══════════════ */}
            <section className="relative grid-bg min-h-screen flex items-center overflow-hidden">
                {/* Glow orbs */}
                <div className="orb w-[700px] h-[700px] bg-blue-600/20 top-[-200px] left-[-200px]" />
                <div className="orb w-[500px] h-[500px] bg-purple-600/15 bottom-[-100px] right-[-100px]" />
                <div className="orb w-[300px] h-[300px] bg-emerald-500/10 top-[40%] right-[20%]" />

                <div className="relative z-10 max-w-7xl mx-auto px-6 py-28 w-full">
                    <div className="text-center max-w-5xl mx-auto">
                        <div className="reveal flex justify-center mb-6">
                            <span className="badge badge-blue">
                                <Radio size={11} className="animate-pulse" />
                                Live Threat Detection · v2.0
                            </span>
                        </div>

                        <h1 className="reveal text-5xl md:text-7xl xl:text-8xl font-black leading-[1.06] mb-8 tracking-tight">
                            <span className="grad-text">AI-Powered</span><br />
                            <span className="text-white">Real-Time Network</span><br />
                            <span className="text-white">Threat Detection</span>
                        </h1>

                        <p className="reveal text-xl md:text-2xl text-gray-400 mb-12 max-w-3xl mx-auto leading-relaxed">
                            Dual Machine Learning Models detect intrusions and DDoS attacks using
                            <span className="text-sky-400 font-semibold"> behavioral flow analysis</span> —
                            with millisecond response and explainable AI verdicts.
                        </p>

                        <div className="reveal flex flex-wrap justify-center gap-4 mb-20">
                            <Link to="/login" className="btn-primary text-white">
                                View Demo <ArrowRight size={18} />
                            </Link>
                            <a href="#solution" className="btn-outline text-white">
                                View Architecture <Layers size={18} />
                            </a>
                        </div>

                        {/* Stats row */}
                        <div className="reveal grid grid-cols-2 md:grid-cols-4 gap-4 max-w-4xl mx-auto">
                            {[
                                { num: '11', label: 'Flow Features', color: 'text-sky-400' },
                                { num: '2', label: 'Specialist ML Models', color: 'text-purple-400' },
                                { num: '<5ms', label: 'Inference Latency', color: 'text-emerald-400' },
                                { num: '100%', label: 'Open Source', color: 'text-rose-400' },
                            ].map(s => (
                                <div key={s.label} className="g-card p-5 text-center">
                                    <div className={`stat-num ${s.color} mb-1`}>{s.num}</div>
                                    <div className="text-gray-500 text-xs font-semibold uppercase tracking-wider">{s.label}</div>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>
            </section>

            {/* ═══════════════ PROBLEM ═══════════════ */}
            <section id="problem" className="py-28 relative">
                <div className="orb w-[400px] h-[400px] bg-red-600/10 top-0 right-0" />
                <div className="max-w-7xl mx-auto px-6">
                    <div className="text-center mb-16 reveal">
                        <span className="badge badge-purple mb-4">The Problem</span>
                        <h2 className="text-4xl md:text-5xl font-black mb-5">
                            Modern Networks Face <span className="grad-text">Invisible Threats</span>
                        </h2>
                        <p className="text-gray-400 text-lg max-w-2xl mx-auto">
                            Traditional firewalls rely on static rules that fail against sophisticated, evolving attacks.
                        </p>
                    </div>

                    <div className="grid md:grid-cols-3 gap-6">
                        {[
                            {
                                icon: <AlertTriangle size={28} className="text-red-400" />,
                                badge: 'badge-purple',
                                badgeText: 'Threat #1',
                                title: 'Network Intrusions',
                                color: 'border-red-500/30',
                                glow: 'bg-red-500/5',
                                points: [
                                    'Port scans map your infrastructure in seconds',
                                    'Brute-force attacks bypass weak credentials',
                                    'Lateral movement exploits trusted internal traffic',
                                    'Zero-day exploits evade signature-based IDS',
                                ],
                            },
                            {
                                icon: <Zap size={28} className="text-orange-400" />,
                                badge: 'badge-blue',
                                badgeText: 'Threat #2',
                                title: 'DDoS Attacks',
                                color: 'border-orange-500/30',
                                glow: 'bg-orange-500/5',
                                points: [
                                    'SYN floods exhaust server connection tables',
                                    'UDP amplification overwhelms bandwidth',
                                    'HTTP floods saturate application resources',
                                    'Multi-vector attacks combine multiple methods',
                                ],
                            },
                            {
                                icon: <Shield size={28} className="text-yellow-400" />,
                                badge: 'badge-green',
                                badgeText: 'Root Cause',
                                title: 'Traditional Firewall Limits',
                                color: 'border-yellow-500/30',
                                glow: 'bg-yellow-500/5',
                                points: [
                                    'Rule-based systems miss behavioral anomalies',
                                    'No context across flows — each packet is isolated',
                                    'High false-positive rates overwhelm SOC teams',
                                    'Cannot adapt to novel attack patterns in real-time',
                                ],
                            },
                        ].map(p => (
                            <div key={p.title} className={`reveal g-card p-8 border ${p.color} ${p.glow}`}>
                                <div className="flex items-start space-x-4 mb-6">
                                    <div className="p-3 rounded-xl bg-white/5 border border-white/10">{p.icon}</div>
                                    <div>
                                        <span className={`badge ${p.badge} mb-2`}>{p.badgeText}</span>
                                        <h3 className="text-xl font-bold text-white">{p.title}</h3>
                                    </div>
                                </div>
                                <ul className="space-y-3">
                                    {p.points.map(pt => (
                                        <li key={pt} className="flex items-start space-x-3 text-gray-400 text-sm">
                                            <ChevronRight size={14} className="text-gray-600 mt-0.5 shrink-0" />
                                            <span>{pt}</span>
                                        </li>
                                    ))}
                                </ul>
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ═══════════════ SOLUTION ARCHITECTURE ═══════════════ */}
            <section id="solution" className="py-28 relative">
                <div className="orb w-[500px] h-[500px] bg-blue-600/10 top-[10%] left-[-100px]" />
                <div className="max-w-7xl mx-auto px-6">
                    <div className="text-center mb-20 reveal">
                        <span className="badge badge-blue mb-4">System Architecture</span>
                        <h2 className="text-4xl md:text-5xl font-black mb-5">
                            Four Layers of <span className="grad-text">Intelligent Defense</span>
                        </h2>
                        <p className="text-gray-400 text-lg max-w-2xl mx-auto">
                            A purpose-built pipeline where each layer feeds the next — raw packets become actionable intelligence.
                        </p>
                    </div>

                    <div className="grid md:grid-cols-2 gap-6 mb-12">
                        {[
                            {
                                num: '01', icon: <Radio size={28} className="text-sky-400" />, color: 'text-sky-400',
                                border: 'border-sky-500/25', glow: 'bg-sky-500/5',
                                title: 'Packet Capture Engine', tech: 'Scapy · libpcap',
                                desc: 'Intercepts raw network packets at the interface level using Scapy. No traffic is missed — IP, TCP, UDP, and ICMP are all parsed and dispatched for flow building in real-time.',
                                tags: ['Interface Resolution', 'IP Layer Parsing', 'Live + PCAP Replay'],
                            },
                            {
                                num: '02', icon: <GitBranch size={28} className="text-purple-400" />, color: 'text-purple-400',
                                border: 'border-purple-500/25', glow: 'bg-purple-500/5',
                                title: 'Flow Builder', tech: '5-Tuple Grouping · Thread-Safe',
                                desc: 'Groups packets into bidirectional flows using 5-tuple keys (src/dst IP, src/dst port, protocol). Flows are tracked, updated, and expired — feeding the ML engine on expiry.',
                                tags: ['5-Tuple Keys', 'Thread-Safe Dict', 'Configurable TTL'],
                            },
                            {
                                num: '03', icon: <Brain size={28} className="text-emerald-400" />, color: 'text-emerald-400',
                                border: 'border-emerald-500/25', glow: 'bg-emerald-500/5',
                                title: 'Dual ML Inference Engine', tech: 'Random Forest · scikit-learn',
                                desc: 'Two specialist models run in parallel: the Threat Classifier detects intrusions (port scans, brute-force, lateral movement) while the DDoS Predictor identifies volumetric flood attacks.',
                                tags: ['Threat RF Model', 'DDoS RF Model', 'Probability Scores', 'Explainable AI'],
                            },
                            {
                                num: '04', icon: <BarChart2 size={28} className="text-rose-400" />, color: 'text-rose-400',
                                border: 'border-rose-500/25', glow: 'bg-rose-500/5',
                                title: 'Real-Time React Dashboard', tech: 'React · Vite · Chart.js',
                                desc: 'A live admin dashboard streams ENGINE_STATE updates every 2 seconds via REST polling. Displays threat scores, traffic charts, IP reputation, active flows, and incident timeline.',
                                tags: ['Live Polling', 'Threat Gauges', 'IP Reputation', 'Alert Log'],
                            },
                        ].map(l => (
                            <div key={l.num} className={`reveal g-card border ${l.border} ${l.glow} p-8`}>
                                <div className="flex items-start space-x-5">
                                    <div>
                                        <div className={`layer-num bg-white/5 border border-white/10 ${l.color} mb-3`}>{l.num}</div>
                                        <div className="p-3 rounded-xl bg-white/5 border border-white/10">{l.icon}</div>
                                    </div>
                                    <div className="flex-1">
                                        <div className="flex flex-wrap items-center gap-2 mb-2">
                                            <h3 className={`text-xl font-bold ${l.color}`}>{l.title}</h3>
                                        </div>
                                        <p className="text-xs text-gray-500 font-mono mb-3">{l.tech}</p>
                                        <p className="text-gray-400 text-sm leading-relaxed mb-4">{l.desc}</p>
                                        <div className="flex flex-wrap gap-2">
                                            {l.tags.map(t => (
                                                <span key={t} className="text-xs bg-white/5 border border-white/10 px-2.5 py-1 rounded-full text-gray-400">{t}</span>
                                            ))}
                                        </div>
                                    </div>
                                </div>
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ═══════════════ CORE FEATURES ═══════════════ */}
            <section id="features" className="py-28 relative">
                <div className="orb w-[400px] h-[400px] bg-emerald-500/10 top-0 right-0" />
                <div className="max-w-7xl mx-auto px-6">
                    <div className="text-center mb-16 reveal">
                        <span className="badge badge-green mb-4">Core Capabilities</span>
                        <h2 className="text-4xl md:text-5xl font-black mb-5">
                            Everything You Need to <span className="grad-text">Detect & Respond</span>
                        </h2>
                        <p className="text-gray-400 text-lg max-w-2xl mx-auto">
                            Ten production-grade capabilities built into a single unified platform.
                        </p>
                    </div>

                    <div className="grid sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 gap-5">
                        {[
                            { icon: <Brain size={22} className="text-sky-400" />, title: 'Dual ML Models', desc: 'Dedicated Random Forest classifiers for intrusion threats and volumetric DDoS — each trained independently on behavioral flow data.', color: 'text-sky-400' },
                            { icon: <Layers size={22} className="text-purple-400" />, title: 'Heuristic + ML Hybrid', desc: 'Rules-based heuristics (SYN flood, port-scan, HTTP flood) run in parallel with ML models — immediate response + learned patterns.', color: 'text-purple-400' },
                            { icon: <Database size={22} className="text-emerald-400" />, title: '11 Engineered Features', desc: 'Duration, packet rate, byte rate, fan-in, fan-out, protocol flags, payload ratio — all engineered from raw 5-tuple flow data.', color: 'text-emerald-400' },
                            { icon: <Activity size={22} className="text-rose-400" />, title: 'In-Flight Flow Analysis', desc: 'Long-lived flows (2s+) are inspected mid-flight without waiting for expiry — enabling early detection of active threats.', color: 'text-rose-400' },
                            { icon: <Globe size={22} className="text-amber-400" />, title: 'IP Reputation System', desc: 'Tracks per-IP threat scores across sessions. Persistent reputation scoring with HIGH/MEDIUM/LOW classification and decay.', color: 'text-amber-400' },
                            { icon: <TrendingUp size={22} className="text-cyan-400" />, title: 'Incident Timeline', desc: 'Every threat lifecycle is logged: detection start, escalation, and auto-recovery timestamps — with full incident history.', color: 'text-cyan-400' },
                            { icon: <Eye size={22} className="text-indigo-400" />, title: 'Explainable AI', desc: 'Detection reasons are surfaced for every verdict — telling analysts which features drove the classification decision.', color: 'text-indigo-400' },
                            { icon: <Zap size={22} className="text-orange-400" />, title: 'Volumetric Override', desc: 'When flow-count aggregates exceed thresholds, a volumetric override forcibly flags DDoS regardless of model probability.', color: 'text-orange-400' },
                            { icon: <Mail size={22} className="text-pink-400" />, title: 'Email Alerts', desc: 'SMTP-powered email notifications fire on CRITICAL and HIGH severity events — with full event context and IP details.', color: 'text-pink-400' },
                            { icon: <RefreshCw size={22} className="text-teal-400" />, title: 'Auto-Recovery State Machine', desc: 'A heartbeat thread decays threat scores and auto-resets to NORMAL state when no evidence of attack is seen for 10 seconds.', color: 'text-teal-400' },
                        ].map(f => (
                            <div key={f.title} className="reveal g-card p-6 group transition-all duration-300 cursor-default">
                                <div className={`p-3 rounded-xl bg-white/5 border border-white/10 w-fit mb-4 group-hover:scale-110 transition-transform`}>
                                    {f.icon}
                                </div>
                                <h3 className={`font-bold text-base mb-2 ${f.color}`}>{f.title}</h3>
                                <p className="text-gray-500 text-sm leading-relaxed">{f.desc}</p>
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ═══════════════ HOW IT WORKS ═══════════════ */}
            <section className="py-28 relative">
                <div className="max-w-7xl mx-auto px-6">
                    <div className="text-center mb-16 reveal">
                        <span className="badge badge-blue mb-4">Detection Pipeline</span>
                        <h2 className="text-4xl md:text-5xl font-black mb-5">
                            From Packet to <span className="grad-text">Intel in Milliseconds</span>
                        </h2>
                    </div>

                    {/* Pipeline steps — horizontal on large, vertical on small */}
                    <div className="reveal flex flex-col md:flex-row items-center justify-center gap-0">
                        {[
                            { icon: <Radio size={20} />, label: 'Traffic', sub: 'Raw packets', color: 'text-sky-400', bg: 'bg-sky-500/15 border-sky-500/30' },
                            { icon: <GitBranch size={20} />, label: 'Flow Builder', sub: '5-tuple groups', color: 'text-purple-400', bg: 'bg-purple-500/15 border-purple-500/30' },
                            { icon: <Cpu size={20} />, label: 'Feature Eng.', sub: '11 features', color: 'text-emerald-400', bg: 'bg-emerald-500/15 border-emerald-500/30' },
                            { icon: <Brain size={20} />, label: 'ML Inference', sub: 'Dual models', color: 'text-rose-400', bg: 'bg-rose-500/15 border-rose-500/30' },
                            { icon: <RefreshCw size={20} />, label: 'State Machine', sub: 'NORMAL/THREAT/DDOS', color: 'text-amber-400', bg: 'bg-amber-500/15 border-amber-500/30' },
                            { icon: <BarChart2 size={20} />, label: 'Dashboard', sub: 'Live alerts', color: 'text-cyan-400', bg: 'bg-cyan-500/15 border-cyan-500/30' },
                        ].map((step, i, arr) => (
                            <div key={step.label} className="flex flex-col md:flex-row items-center">
                                <div className="flex flex-col items-center text-center">
                                    <div className={`w-14 h-14 rounded-2xl border ${step.bg} flex items-center justify-center ${step.color} mb-3`}>
                                        {step.icon}
                                    </div>
                                    <div className={`text-sm font-bold ${step.color}`}>{step.label}</div>
                                    <div className="text-gray-600 text-xs mt-0.5">{step.sub}</div>
                                </div>
                                {i < arr.length - 1 && (
                                    <div className="w-0.5 md:w-12 h-8 md:h-0.5 bg-gradient-to-b md:bg-gradient-to-r from-white/10 to-white/5 mx-4 my-2 md:my-0 shrink-0" />
                                )}
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ═══════════════ ML INTELLIGENCE ═══════════════ */}
            <section id="ml" className="py-28 relative">
                <div className="orb w-[600px] h-[600px] bg-purple-600/10 top-0 left-[-200px]" />
                <div className="max-w-7xl mx-auto px-6">
                    <div className="text-center mb-16 reveal">
                        <span className="badge badge-purple mb-4">ML Intelligence</span>
                        <h2 className="text-4xl md:text-5xl font-black mb-5">
                            Behavioral Anomaly Detection <br />
                            <span className="grad-text">Powered by Random Forest</span>
                        </h2>
                    </div>

                    <div className="grid md:grid-cols-2 gap-8 items-start">
                        <div className="space-y-5">
                            {[
                                { icon: <Brain size={20} className="text-purple-400" />, title: 'Dual Specialist Classifiers', body: 'Rather than a single general-purpose model, IntrusionX deploys two independently trained Random Forest classifiers. The Threat model focuses on intrusive behaviors (scanning, brute-force, lateral movement). The DDoS model specializes on volumetric flood signatures.', color: 'border-purple-500/30' },
                                { icon: <TrendingUp size={20} className="text-sky-400" />, title: 'Probability Thresholding', body: 'Each model outputs a probability score (0.0–1.0). Configurable thresholds (default: Threat ≥ 0.75, DDoS ≥ 0.80) determine verdicts. Scores are decayed organically between events so charts reflect real-time risk.', color: 'border-sky-500/30' },
                                { icon: <Eye size={20} className="text-emerald-400" />, title: 'Explainable Verdicts', body: 'Every detection verdict includes a human-readable reason — e.g. "ML DDoS (0.94) | Volumetric Overload" — enabling analysts to understand what triggered the alert and tune thresholds accordingly.', color: 'border-emerald-500/30' },
                                { icon: <Zap size={20} className="text-amber-400" />, title: 'Volumetric Override Layer', body: 'A second line of defence: if flow-count aggregates at a destination exceed 150 flows/window (LIVE) or any threshold (SIMULATION), the DDoS score is forced to 0.99 regardless of model output — catching edge cases.', color: 'border-amber-500/30' },
                            ].map(c => (
                                <div key={c.title} className={`reveal g-card border ${c.color} p-6`}>
                                    <div className="flex items-start space-x-4">
                                        <div className="p-2.5 rounded-xl bg-white/5 border border-white/10 shrink-0">{c.icon}</div>
                                        <div>
                                            <h3 className="font-bold text-white mb-2">{c.title}</h3>
                                            <p className="text-gray-400 text-sm leading-relaxed">{c.body}</p>
                                        </div>
                                    </div>
                                </div>
                            ))}
                        </div>

                        {/* Feature importance visual */}
                        <div className="reveal g-card p-8 border border-purple-500/20">
                            <h3 className="font-bold text-white mb-1">Feature Importance</h3>
                            <p className="text-gray-500 text-xs mb-6 font-mono">11 Engineered Flow Features → ML Input Vector</p>
                            {[
                                { name: 'Packet Rate (pps)', pct: 91, color: 'bg-sky-500' },
                                { name: 'Byte Rate (bps)', pct: 84, color: 'bg-purple-500' },
                                { name: 'Flow Duration', pct: 76, color: 'bg-emerald-500' },
                                { name: 'Fan-out (unique dst ports)', pct: 72, color: 'bg-rose-500' },
                                { name: 'Fan-in (unique src IPs)', pct: 65, color: 'bg-amber-500' },
                                { name: 'Protocol (TCP/UDP)', pct: 58, color: 'bg-cyan-500' },
                                { name: 'Payload Ratio', pct: 47, color: 'bg-indigo-500' },
                                { name: 'Packet Count', pct: 40, color: 'bg-pink-500' },
                            ].map(f => (
                                <div key={f.name} className="mb-3">
                                    <div className="flex justify-between text-xs mb-1">
                                        <span className="text-gray-400 font-medium">{f.name}</span>
                                        <span className="text-gray-500">{f.pct}%</span>
                                    </div>
                                    <div className="h-2 bg-white/5 rounded-full overflow-hidden">
                                        <div className={`h-full ${f.color} rounded-full opacity-80`} style={{ width: `${f.pct}%` }} />
                                    </div>
                                </div>
                            ))}
                        </div>
                    </div>
                </div>
            </section>

            {/* ═══════════════ DASHBOARD PREVIEW ═══════════════ */}
            <section className="py-28 relative">
                <div className="orb w-[400px] h-[400px] bg-cyan-500/10 top-0 right-0" />
                <div className="max-w-7xl mx-auto px-6">
                    <div className="text-center mb-16 reveal">
                        <span className="badge badge-green mb-4">Live Dashboard</span>
                        <h2 className="text-4xl md:text-5xl font-black mb-5">
                            Real-Time Visibility <span className="grad-text">at a Glance</span>
                        </h2>
                    </div>

                    <div className="reveal g-card border border-sky-500/20 p-6 overflow-hidden">
                        {/* Mock top bar */}
                        <div className="flex items-center justify-between mb-6 pb-4 border-b border-white/5">
                            <div className="flex items-center space-x-3">
                                <div className="w-3 h-3 rounded-full bg-red-500/70" />
                                <div className="w-3 h-3 rounded-full bg-amber-500/70" />
                                <div className="w-3 h-3 rounded-full bg-emerald-500/70" />
                                <span className="text-gray-500 text-xs ml-3 font-mono">IntrusionX · Admin Dashboard · Live</span>
                            </div>
                            <span className="badge badge-green text-xs">
                                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400 animate-pulse inline-block" />
                                OPERATIONAL
                            </span>
                        </div>

                        {/* Metric cards */}
                        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-6">
                            {[
                                { label: 'Network State', val: 'NORMAL', color: 'text-emerald-400', bg: 'bg-emerald-500/10 border-emerald-500/20' },
                                { label: 'Threat Score', val: '0.12', color: 'text-sky-400', bg: 'bg-sky-500/10 border-sky-500/20' },
                                { label: 'DDoS Risk', val: '0.04', color: 'text-purple-400', bg: 'bg-purple-500/10 border-purple-500/20' },
                                { label: 'Active Flows', val: '47', color: 'text-amber-400', bg: 'bg-amber-500/10 border-amber-500/20' },
                            ].map(m => (
                                <div key={m.label} className={`border ${m.bg} rounded-xl p-4 text-center`}>
                                    <div className={`text-2xl font-black ${m.color} mb-1`}>{m.val}</div>
                                    <div className="text-gray-500 text-xs font-semibold uppercase tracking-wider">{m.label}</div>
                                </div>
                            ))}
                        </div>

                        {/* Charts row */}
                        <div className="grid md:grid-cols-3 gap-4 mb-4">
                            {/* Traffic chart mock */}
                            <div className="md:col-span-2 bg-white/3 border border-white/5 rounded-xl p-4">
                                <div className="text-xs text-gray-500 font-semibold uppercase mb-3">Traffic Volume (Last 2 min)</div>
                                <div className="flex items-end h-20 space-x-1">
                                    {[22, 35, 28, 45, 60, 38, 55, 70, 42, 65, 58, 80, 48, 72, 55, 68, 40, 60, 75, 52, 64, 78, 56, 83, 60, 72, 88, 65, 70, 92].map((v, i) => (
                                        <div key={i} className="flex-1 mock-bar bg-sky-500/50 rounded-t"
                                            style={{ height: `${v}%`, opacity: 0.4 + i * 0.02 }} />
                                    ))}
                                </div>
                            </div>
                            {/* Protocol distribution mock */}
                            <div className="bg-white/3 border border-white/5 rounded-xl p-4">
                                <div className="text-xs text-gray-500 font-semibold uppercase mb-4">Protocol Distribution</div>
                                <div className="space-y-3">
                                    {[
                                        { proto: 'TCP', pct: 62, color: 'bg-sky-500' },
                                        { proto: 'UDP', pct: 28, color: 'bg-purple-500' },
                                        { proto: 'ICMP', pct: 8, color: 'bg-emerald-500' },
                                        { proto: 'OTHER', pct: 2, color: 'bg-gray-500' },
                                    ].map(p => (
                                        <div key={p.proto}>
                                            <div className="flex justify-between text-xs mb-1">
                                                <span className="text-gray-400">{p.proto}</span>
                                                <span className="text-gray-500">{p.pct}%</span>
                                            </div>
                                            <div className="h-1.5 bg-white/5 rounded-full">
                                                <div className={`h-full ${p.color} rounded-full opacity-70`} style={{ width: `${p.pct}%` }} />
                                            </div>
                                        </div>
                                    ))}
                                </div>
                            </div>
                        </div>

                        {/* Alert log mock */}
                        <div className="bg-white/3 border border-white/5 rounded-xl p-4">
                            <div className="text-xs text-gray-500 font-semibold uppercase mb-3">Recent Alerts</div>
                            <div className="space-y-2 font-mono text-xs">
                                {[
                                    { time: '11:43:21', type: 'ML_DDOS', sev: 'CRITICAL', ip: '192.168.1.45', msg: 'DDoS confirmed P=0.97' },
                                    { time: '11:43:15', type: 'HEURISTIC_SYN', sev: 'HIGH', ip: '10.0.0.12', msg: 'SYN flood threshold exceeded' },
                                    { time: '11:42:58', type: 'ML_THREAT', sev: 'HIGH', ip: '172.16.5.200', msg: 'Intrusion detected P=0.81' },
                                ].map(a => (
                                    <div key={a.time} className="flex items-center space-x-3 text-gray-500">
                                        <span className="text-gray-600 w-16 shrink-0">{a.time}</span>
                                        <span className={`w-20 shrink-0 ${a.sev === 'CRITICAL' ? 'text-red-400' : 'text-amber-400'}`}>{a.sev}</span>
                                        <span className="text-sky-500 w-24 shrink-0">{a.type}</span>
                                        <span className="text-purple-400 w-28 shrink-0">{a.ip}</span>
                                        <span className="text-gray-600 truncate">{a.msg}</span>
                                    </div>
                                ))}
                            </div>
                        </div>
                    </div>
                </div>
            </section>

            {/* ═══════════════ TECH STACK ═══════════════ */}
            <section id="stack" className="py-28 relative">
                <div className="max-w-7xl mx-auto px-6">
                    <div className="text-center mb-16 reveal">
                        <span className="badge badge-blue mb-4">Technology Stack</span>
                        <h2 className="text-4xl md:text-5xl font-black mb-5">
                            Built on <span className="grad-text">Production-Grade Tech</span>
                        </h2>
                    </div>

                    <div className="grid md:grid-cols-3 gap-6">
                        {[
                            {
                                icon: <Server size={24} className="text-sky-400" />, title: 'Backend', color: 'border-sky-500/30 bg-sky-500/5',
                                items: ['Python 3.10+ · Flask REST API', 'Scapy · libpcap packet capture', 'scikit-learn Random Forest', 'MySQL · Connection Pooling', 'Threading · Event-driven'],
                            },
                            {
                                icon: <Globe size={24} className="text-purple-400" />, title: 'Frontend', color: 'border-purple-500/30 bg-purple-500/5',
                                items: ['React 18 · Vite build tool', 'TailwindCSS · Glassmorphism', 'Chart.js · Live visualizations', 'Axios · REST client', 'React Router · SPA routing'],
                            },
                            {
                                icon: <Lock size={24} className="text-emerald-400" />, title: 'Security & Infra', color: 'border-emerald-500/30 bg-emerald-500/5',
                                items: ['Session-based auth · Flask sessions', 'CORS protection · Origin whitelist', 'bcrypt password hashing', 'SMTP email notifications', '.env secrets management'],
                            },
                        ].map(s => (
                            <div key={s.title} className={`reveal g-card border ${s.color} p-8`}>
                                <div className="flex items-center space-x-3 mb-6">
                                    <div className="p-2.5 rounded-xl bg-white/5 border border-white/10">{s.icon}</div>
                                    <h3 className="text-xl font-bold text-white">{s.title}</h3>
                                </div>
                                <ul className="space-y-3">
                                    {s.items.map(it => (
                                        <li key={it} className="flex items-center space-x-3 text-gray-400 text-sm">
                                            <CheckCircle size={14} className="text-emerald-500 shrink-0" />
                                            <span>{it}</span>
                                        </li>
                                    ))}
                                </ul>
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ═══════════════ WHY IT STANDS OUT ═══════════════ */}
            <section className="py-28 relative">
                <div className="orb w-[500px] h-[500px] bg-blue-600/10 bottom-0 left-[-100px]" />
                <div className="max-w-7xl mx-auto px-6">
                    <div className="text-center mb-16 reveal">
                        <span className="badge badge-green mb-4">Differentiators</span>
                        <h2 className="text-4xl md:text-5xl font-black mb-5">
                            Why IntrusionX <span className="grad-text">Stands Apart</span>
                        </h2>
                    </div>

                    <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-5">
                        {[
                            { icon: <Brain size={22} className="text-purple-400" />, title: 'Dual Specialist ML Models', body: 'Two independently trained Random Forest classifiers — one for intrusion, one for DDoS. Specialist models outperform generalist approaches in both precision and recall.', color: 'border-purple-500/25' },
                            { icon: <Layers size={22} className="text-sky-400" />, title: 'Full-Stack Implementation', body: 'From raw packet bytes to an animated React dashboard — a complete vertical slice from capture engine to admin portal, all in one cohesive system.', color: 'border-sky-500/25' },
                            { icon: <AlertTriangle size={22} className="text-rose-400" />, title: 'Multi-Vector Detection', body: 'Detects 8+ attack categories simultaneously: SYN flood, UDP flood, port scan, brute-force, HTTP flood, DDoS, multi-vector, and ML-classified anomalies.', color: 'border-rose-500/25' },
                            { icon: <Zap size={22} className="text-amber-400" />, title: 'Real-Time Inference', body: 'Flows are analyzed within milliseconds of expiry using in-memory state. No database round-trips in the hot path — sub-5ms inference for expired flows.', color: 'border-amber-500/25' },
                            { icon: <Terminal size={22} className="text-emerald-400" />, title: 'Production-Grade Architecture', body: 'Thread-safe flow tracking, connection pooling, CORS-protected REST API, session auth, rolling history ring buffer, and graceful stop/restart of the capture engine.', color: 'border-emerald-500/25' },
                            { icon: <Eye size={22} className="text-cyan-400" />, title: 'Transparent AI Decisions', body: 'Every ML verdict comes with a detection reason string viewable in the Live Packet Inspector — operator trust through explainability, not black-box outputs.', color: 'border-cyan-500/25' },
                        ].map(d => (
                            <div key={d.title} className={`reveal g-card border ${d.color} p-7`}>
                                <div className="p-3 rounded-xl bg-white/5 border border-white/10 w-fit mb-4">{d.icon}</div>
                                <h3 className="text-lg font-bold text-white mb-2">{d.title}</h3>
                                <p className="text-gray-500 text-sm leading-relaxed">{d.body}</p>
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ═══════════════ FINAL CTA ═══════════════ */}
            <section className="py-28 relative">
                <div className="orb w-[600px] h-[600px] bg-blue-600/15 top-[-100px] left-1/2 -translate-x-1/2" />
                <div className="max-w-4xl mx-auto px-6 text-center relative z-10">
                    <div className="reveal g-card border border-sky-500/20 bg-sky-500/5 p-16">
                        <span className="badge badge-blue mb-6">Get Started</span>
                        <h2 className="text-4xl md:text-6xl font-black mb-6">
                            Secure Networks with <br />
                            <span className="grad-text">Intelligent Defense</span>
                        </h2>
                        <p className="text-gray-400 text-lg mb-10 max-w-xl mx-auto">
                            IntrusionX brings dual-model ML detection, real-time flow analysis, and
                            an operator-grade dashboard into one cohesive platform.
                        </p>
                        <div className="flex flex-wrap justify-center gap-4">
                            <Link to="/login" className="btn-primary text-white">
                                Try Demo <ArrowRight size={18} />
                            </Link>
                            <a href="https://github.com/Akshaykumarpv03/Network-Intrusion-Detection-System"
                                target="_blank" rel="noopener noreferrer" className="btn-outline text-white">
                                View Source Code <Terminal size={18} />
                            </a>
                        </div>
                    </div>
                </div>
            </section>

            {/* ═══════════════ FOOTER ═══════════════ */}
            <footer className="border-t border-white/5 bg-black/30 backdrop-blur-md py-10">
                <div className="max-w-7xl mx-auto px-6 flex flex-col md:flex-row items-center justify-between gap-4">
                    <div className="flex items-center space-x-3">
                        <img src="/logo.png" alt="IntrusionX" className="h-7 w-auto object-contain opacity-70" />
                        <span className="text-gray-500 font-bold text-sm">IntrusionX</span>
                    </div>
                    <p className="text-gray-600 text-sm">© 2026 IntrusionX · AI-Powered Network Intrusion Detection</p>
                    <div className="flex items-center space-x-6 text-gray-600 text-sm">
                        <a href="#problem" className="hover:text-gray-400 transition-colors">Problem</a>
                        <a href="#solution" className="hover:text-gray-400 transition-colors">Architecture</a>
                        <a href="#ml" className="hover:text-gray-400 transition-colors">ML Engine</a>
                        <Link to="/login" className="hover:text-gray-400 transition-colors">Admin</Link>
                    </div>
                </div>
            </footer>
        </div>
    );
}
