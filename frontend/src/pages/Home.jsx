import { useEffect } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, Shield, Activity, Brain, Zap, Eye, Mail, RefreshCw, ChevronRight } from 'lucide-react';

function useReveal() {
    useEffect(() => {
        const els = document.querySelectorAll('.rx');
        const io = new IntersectionObserver(
            entries => entries.forEach(e => { if (e.isIntersecting) { e.target.classList.add('rx-on'); io.unobserve(e.target); } }),
            { threshold: 0.1 }
        );
        els.forEach(el => io.observe(el));
        return () => io.disconnect();
    }, []);
}

const FEATURES = [
    { icon: <Brain size={22} className="text-blue-400" />, title: 'Dual ML Detection', desc: 'Two specialist Random Forest models — one for intrusions, one for DDoS. Higher precision than single-model approaches.' },
    { icon: <Zap size={22} className="text-purple-400" />, title: 'Real-Time Analysis', desc: 'Flows are analyzed in milliseconds upon expiry. No batch processing — immediate threat verdicts on live traffic.' },
    { icon: <Eye size={22} className="text-cyan-400" />, title: 'Explainable AI', desc: 'Every alert includes a plain-English reason — packet rate, flow duration, fan-out — not just a score.' },
    { icon: <Shield size={22} className="text-green-400" />, title: 'Multi-Vector Coverage', desc: 'Detects SYN floods, UDP floods, port scans, brute-force, HTTP floods, DDoS, and lateral movement simultaneously.' },
    { icon: <Activity size={22} className="text-rose-400" />, title: 'Live Dashboard', desc: 'React admin panel streams threat scores, traffic charts, IP reputation, and incident timeline in real-time.' },
    { icon: <Mail size={22} className="text-amber-400" />, title: 'Instant Email Alerts', desc: 'SMTP notifications fire automatically on HIGH and CRITICAL severity events with full event context.' },
];

const STEPS = [
    { num: '01', title: 'Capture', desc: 'Scapy intercepts raw packets on your network interface — live or from PCAP files.' },
    { num: '02', title: 'Analyze', desc: 'Packets are grouped into behavioral flows, 11 features extracted, and passed to ML models.' },
    { num: '03', title: 'Respond', desc: 'Verdicts drive the state machine — alerts fire, dashboard updates, and emails dispatch instantly.' },
];

export default function Home() {
    useReveal();

    return (
        <div className="min-h-screen text-white" style={{ fontFamily: "'Inter', -apple-system, sans-serif" }}>
            <style>{`
                @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800;900&display=swap');
                .rx  { opacity:0; transform:translateY(20px); transition:.5s ease; }
                .rx-on { opacity:1; transform:none; }
                .g { background:linear-gradient(135deg,#60a5fa,#a78bfa); -webkit-background-clip:text; -webkit-text-fill-color:transparent; background-clip:text; }
                .card { background:rgba(255,255,255,.04); border:1px solid rgba(255,255,255,.08); border-radius:1rem; transition:.2s; }
                .card:hover { background:rgba(255,255,255,.07); border-color:rgba(96,165,250,.3); }
                .pill { display:inline-flex; align-items:center; gap:.4rem; padding:.25rem .9rem; border-radius:9999px; font-size:.7rem; font-weight:700; letter-spacing:.07em; text-transform:uppercase; background:rgba(96,165,250,.1); border:1px solid rgba(96,165,250,.25); color:#60a5fa; }
                .btn-main { display:inline-flex; align-items:center; gap:.5rem; padding:.8rem 1.75rem; background:linear-gradient(135deg,#3b82f6,#6366f1); border-radius:.75rem; font-weight:700; font-size:.95rem; transition:.22s; }
                .btn-main:hover { opacity:.9; transform:translateY(-1px); }
                .btn-ghost { display:inline-flex; align-items:center; gap:.5rem; padding:.8rem 1.75rem; border:1px solid rgba(255,255,255,.12); border-radius:.75rem; font-weight:700; font-size:.95rem; transition:.22s; background:transparent; }
                .btn-ghost:hover { background:rgba(255,255,255,.06); }
                .step-num { font-size:3rem; font-weight:900; line-height:1; background:linear-gradient(135deg,#3b82f6,#6366f1); -webkit-background-clip:text; -webkit-text-fill-color:transparent; background-clip:text; }
            `}</style>

            {/* ── NAV ── */}
            <nav className="sticky top-0 z-50 backdrop-blur-xl border-b border-white/5" style={{ background: 'rgba(8,8,20,.8)' }}>
                <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between">
                    <div className="flex items-center gap-2.5">
                        <img src="/logo.png" alt="IntrusionX" className="h-8 object-contain" />
                        <span className="font-black text-lg tracking-tight">IntrusionX</span>
                    </div>
                    <div className="hidden md:flex items-center gap-7 text-sm text-gray-400 font-medium">
                        <a href="#features" className="hover:text-white transition-colors">Features</a>
                        <a href="#how" className="hover:text-white transition-colors">How it works</a>
                        <a href="#cta" className="hover:text-white transition-colors">Get started</a>
                    </div>
                    <Link to="/login" className="btn-main text-white text-sm py-2 px-4">
                        Admin Login <ArrowRight size={15} />
                    </Link>
                </div>
            </nav>

            {/* ── HERO ── */}
            <section className="relative" style={{ background: 'radial-gradient(ellipse 80% 60% at 50% -10%,rgba(59,130,246,.15) 0%,transparent 70%)' }}>
                <div className="max-w-4xl mx-auto px-6 pt-28 pb-24 text-center">
                    <div className="rx mb-6">
                        <span className="pill">AI-Powered Threat Detection</span>
                    </div>
                    <h1 className="rx text-5xl md:text-6xl font-black leading-tight mb-6" style={{ letterSpacing: '-.02em' }}>
                        Detect Network Threats<br />
                        <span className="g">Before They Strike</span>
                    </h1>
                    <p className="rx text-xl text-gray-400 mb-10 max-w-xl mx-auto leading-relaxed">
                        IntrusionX uses dual ML models to identify intrusions and DDoS attacks in real-time —
                        with behavioral flow analysis and explainable AI verdicts.
                    </p>
                    <div className="rx flex flex-wrap justify-center gap-4">
                        <Link to="/login" className="btn-main text-white">
                            Open Dashboard <ArrowRight size={18} />
                        </Link>
                        <a href="#features" className="btn-ghost text-white">
                            See Features
                        </a>
                    </div>
                </div>

                {/* Stats strip */}
                <div className="rx border-t border-b border-white/5" style={{ background: 'rgba(255,255,255,.02)' }}>
                    <div className="max-w-4xl mx-auto px-6 py-8 grid grid-cols-2 md:grid-cols-4 gap-6 text-center">
                        {[
                            { val: '2', label: 'ML Models' },
                            { val: '11', label: 'Flow Features' },
                            { val: '8+', label: 'Attack Types' },
                            { val: '<5ms', label: 'Inference Time' },
                        ].map(s => (
                            <div key={s.label}>
                                <div className="text-2xl font-black text-blue-400 mb-1">{s.val}</div>
                                <div className="text-sm text-gray-500 font-medium">{s.label}</div>
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ── FEATURES ── */}
            <section id="features" className="py-24">
                <div className="max-w-6xl mx-auto px-6">
                    <div className="rx text-center mb-14">
                        <p className="text-sm font-semibold text-blue-400 uppercase tracking-widest mb-3">Features</p>
                        <h2 className="text-3xl md:text-4xl font-black mb-4">Everything you need to defend your network</h2>
                        <p className="text-gray-500 max-w-lg mx-auto">Built for real environments — from live packet capture to a production-grade admin dashboard.</p>
                    </div>
                    <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-5">
                        {FEATURES.map(f => (
                            <div key={f.title} className="rx card p-6">
                                <div className="mb-4 p-2.5 bg-white/5 border border-white/8 rounded-xl w-fit">{f.icon}</div>
                                <h3 className="font-bold text-white mb-2">{f.title}</h3>
                                <p className="text-gray-500 text-sm leading-relaxed">{f.desc}</p>
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ── HOW IT WORKS ── */}
            <section id="how" className="py-24 border-t border-white/5">
                <div className="max-w-4xl mx-auto px-6">
                    <div className="rx text-center mb-14">
                        <p className="text-sm font-semibold text-blue-400 uppercase tracking-widest mb-3">How it works</p>
                        <h2 className="text-3xl md:text-4xl font-black mb-4">From packet to alert in milliseconds</h2>
                    </div>
                    <div className="grid md:grid-cols-3 gap-8">
                        {STEPS.map((s, i) => (
                            <div key={s.num} className="rx text-center">
                                <div className="step-num mb-3">{s.num}</div>
                                <h3 className="font-bold text-white text-lg mb-2">{s.title}</h3>
                                <p className="text-gray-500 text-sm leading-relaxed">{s.desc}</p>
                                {i < STEPS.length - 1 && (
                                    <div className="hidden md:block absolute" />
                                )}
                            </div>
                        ))}
                    </div>
                </div>
            </section>

            {/* ── CTA ── */}
            <section id="cta" className="py-24 border-t border-white/5">
                <div className="max-w-2xl mx-auto px-6 text-center">
                    <div className="rx">
                        <h2 className="text-3xl md:text-4xl font-black mb-4">
                            Ready to secure your network?
                        </h2>
                        <p className="text-gray-500 mb-8 text-lg">
                            Open the admin dashboard and start monitoring your traffic in real-time.
                        </p>
                        <div className="flex flex-wrap justify-center gap-4">
                            <Link to="/login" className="btn-main text-white">
                                Get Started <ArrowRight size={18} />
                            </Link>
                            <a href="https://github.com/Akshaykumarpv03/Network-Intrusion-Detection-System"
                                target="_blank" rel="noopener noreferrer" className="btn-ghost text-white">
                                View on GitHub
                            </a>
                        </div>
                    </div>
                </div>
            </section>

            {/* ── FOOTER ── */}
            <footer className="border-t border-white/5 py-8">
                <div className="max-w-6xl mx-auto px-6 flex flex-col md:flex-row items-center justify-between gap-4 text-sm text-gray-600">
                    <div className="flex items-center gap-2">
                        <img src="/logo.png" alt="IntrusionX" className="h-6 object-contain opacity-50" />
                        <span className="font-semibold">IntrusionX</span>
                    </div>
                    <p>© 2026 IntrusionX. AI-Powered Network Intrusion Detection.</p>
                    <div className="flex items-center gap-5">
                        <a href="#features" className="hover:text-gray-400 transition-colors">Features</a>
                        <a href="#how" className="hover:text-gray-400 transition-colors">How it works</a>
                        <Link to="/login" className="hover:text-gray-400 transition-colors">Admin</Link>
                    </div>
                </div>
            </footer>
        </div>
    );
}
