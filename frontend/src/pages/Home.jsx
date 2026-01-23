import { Link } from 'react-router-dom';
import { Shield, Activity, Lock, ArrowRight } from 'lucide-react';

export default function Home() {
    return (
        <div className="min-h-screen bg-gray-900 text-white font-sans selection:bg-blue-500 selection:text-white">
            {/* Navbar */}
            <nav className="container mx-auto px-6 py-4 flex justify-between items-center">
                <div className="flex items-center space-x-2">
                    <Shield className="text-blue-500" size={32} />
                    <span className="text-2xl font-bold tracking-tight">NIDS AI</span>
                </div>
                <Link to="/login" className="px-5 py-2 rounded-full border border-blue-500 text-blue-400 hover:bg-blue-500 hover:text-white transition-all font-medium">
                    Login
                </Link>
            </nav>

            {/* Hero Section */}
            <header className="container mx-auto px-6 py-20 text-center">
                <div className="max-w-4xl mx-auto">
                    <h1 className="text-5xl md:text-7xl font-extrabold mb-8 leading-tight bg-gradient-to-r from-blue-400 to-purple-500 bg-clip-text text-transparent">
                        Next-Gen Network Security
                    </h1>
                    <p className="text-xl md:text-2xl text-gray-400 mb-10 max-w-2xl mx-auto">
                        Real-time intrusion detection and DDoS prevention powered by advanced machine learning. Secure your infrastructure today.
                    </p>
                    <div className="flex justify-center space-x-4">
                        <Link to="/login" className="px-8 py-4 bg-blue-600 hover:bg-blue-700 rounded-lg text-lg font-bold transition-all transform hover:scale-105 shadow-lg shadow-blue-500/30 flex items-center">
                            Get Started <ArrowRight className="ml-2" size={20} />
                        </Link>
                    </div>
                </div>
            </header>

            {/* Features Grid */}
            <section className="container mx-auto px-6 py-16">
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
            <footer className="border-t border-gray-800 mt-20 py-8 text-center text-gray-500">
                <p>© 2026 NIDS AI Project. All rights reserved.</p>
            </footer>
        </div>
    );
}

function FeatureCard({ icon, title, desc }) {
    return (
        <div className="bg-gray-800 p-8 rounded-xl border border-gray-700 hover:border-gray-500 transition-colors">
            <div className="mb-6">{icon}</div>
            <h3 className="text-xl font-bold mb-3">{title}</h3>
            <p className="text-gray-400 leading-relaxed">{desc}</p>
        </div>
    );
}
