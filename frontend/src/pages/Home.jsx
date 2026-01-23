import { Link } from 'react-router-dom';
import { Shield, Activity, Lock, ArrowRight } from 'lucide-react';

export default function Home() {
    return (
        <div className="min-h-screen text-white font-sans selection:bg-blue-500 selection:text-white">
            {/* Navbar */}
            <nav className="container mx-auto px-6 py-6 flex justify-between items-center relative z-10">
                <div className="flex items-center space-x-3 glass-panel px-4 py-2">
                    <Shield className="text-blue-400 animate-pulse-slow" size={28} />
                    <span className="text-2xl font-bold tracking-tight text-glow">NIDS AI</span>
                </div>
                <Link to="/login" className="px-6 py-2 rounded-full border border-blue-500/50 bg-blue-500/10 text-blue-400 hover:bg-blue-500 hover:text-white transition-all font-medium backdrop-blur-sm shadow-lg hover:shadow-blue-500/20">
                    Login
                </Link>
            </nav>

            {/* Hero Section */}
            <header className="container mx-auto px-6 py-24 text-center relative z-10">
                <div className="max-w-4xl mx-auto">
                    <div className="animate-float">
                        <h1 className="text-6xl md:text-8xl font-black mb-6 leading-tight bg-gradient-to-r from-blue-400 via-purple-500 to-pink-500 bg-clip-text text-transparent drop-shadow-2xl">
                            Next-Gen <br /> Security
                        </h1>
                    </div>
                    <p className="text-xl md:text-2xl text-gray-300 mb-12 max-w-2xl mx-auto leading-relaxed">
                        Advanced intrusion detection and DDoS prevention driven by <span className="text-blue-400 font-semibold">Real-Time AI</span> analysis.
                    </p>
                    <div className="flex justify-center space-x-6">
                        <Link to="/login" className="group relative px-8 py-4 bg-blue-600 rounded-xl text-lg font-bold transition-all shadow-lg hover:shadow-blue-500/40 hover:-translate-y-1 overflow-hidden">
                            <span className="relative z-10 flex items-center">
                                Get Started <ArrowRight className="ml-2 group-hover:translate-x-1 transition-transform" size={20} />
                            </span>
                            <div className="absolute inset-0 bg-gradient-to-r from-blue-600 to-purple-600 opacity-0 group-hover:opacity-100 transition-opacity"></div>
                        </Link>
                    </div>
                </div>
            </header>

            {/* Features Grid */}
            <section className="container mx-auto px-6 py-20 relative z-10">
                <div className="grid md:grid-cols-3 gap-8">
                    <FeatureCard
                        icon={<Activity size={40} className="text-green-400" />}
                        title="Real-Time Monitoring"
                        desc="Live traffic analysis with instant visualization of network flows and packet stats."
                    />
                    <FeatureCard
                        icon={<Shield size={40} className="text-blue-400" />}
                        title="AI Detection"
                        desc="Two-stage ML engine detects threats and proactively mitigates DDoS attacks."
                    />
                    <FeatureCard
                        icon={<Lock size={40} className="text-purple-400" />}
                        title="Admin Control"
                        desc="Full administrative control with secure login, alert management, and system configuration."
                    />
                </div>
            </section>

            {/* Footer */}
            <footer className="border-t border-white/5 bg-black/20 mt-20 py-8 text-center text-gray-500 backdrop-blur-md">
                <p>© 2026 NIDS AI Project. All rights reserved.</p>
            </footer>
        </div>
    );
}

function FeatureCard({ icon, title, desc }) {
    return (
        <div className="glass-panel glass-panel-hover p-8 group">
            <div className="mb-6 p-4 bg-white/5 rounded-full w-fit group-hover:scale-110 transition-transform duration-300 border border-white/5 shadow-inner">
                {icon}
            </div>
            <h3 className="text-xl font-bold mb-3 text-gray-100">{title}</h3>
            <p className="text-gray-400 leading-relaxed font-light">{desc}</p>
        </div>
    );
}
