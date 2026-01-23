import { Link, Outlet } from 'react-router-dom';
import { LayoutDashboard, Settings, ShieldAlert, LogOut, Menu } from 'lucide-react';
import { useState } from 'react';

export default function Layout() {
    const [sidebarOpen, setSidebarOpen] = useState(true);

    return (
        <div className="flex h-screen bg-transparent text-gray-100 font-sans overflow-hidden">
            {/* Sidebar */}
            <aside className={`${sidebarOpen ? 'w-64' : 'w-20'} glass-panel border-r border-white/10 flex flex-col m-4 rounded-2xl transition-all duration-300`}>
                <div className="p-4 border-b border-white/10 flex items-center justify-between">
                    <span className={`font-bold text-xl text-blue-400 text-glow ${!sidebarOpen && 'hidden'}`}>NIDS AI</span>
                    <button onClick={() => setSidebarOpen(!sidebarOpen)} className="p-1 hover:bg-white/10 rounded-lg transition-colors">
                        <Menu size={20} />
                    </button>
                </div>

                <nav className="flex-1 p-4 space-y-2">
                    <NavLink to="/app/dashboard" icon={<LayoutDashboard size={20} />} label="Dashboard" isOpen={sidebarOpen} />
                    <NavLink to="/app/admin" icon={<Settings size={20} />} label="Admin Panel" isOpen={sidebarOpen} />
                    <NavLink to="/app/alerts" icon={<ShieldAlert size={20} />} label="Alerts" isOpen={sidebarOpen} />
                </nav>

                <div className="p-4 border-t border-white/10">
                    <Link to="/" className="flex items-center w-full p-2 text-red-400 hover:bg-white/10 rounded-lg transition-colors" onClick={() => {
                        // Optional: Call logout API here if needed
                    }}>
                        <LogOut size={20} />
                        {sidebarOpen && <span className="ml-3">Logout</span>}
                    </Link>
                </div>
            </aside>

            {/* Main Content */}
            <main className="flex-1 overflow-auto p-4 pl-0">
                <header className="glass-panel p-4 mb-6 flex items-center justify-between sticky top-0 z-20">
                    <h2 className="text-xl font-semibold text-white/90">Network Monitor</h2>
                    <div className="flex items-center space-x-4">
                        <span className="text-sm text-gray-400">System Status:</span>
                        <span className="flex items-center text-green-400 text-sm font-medium bg-green-500/10 px-3 py-1 rounded-full border border-green-500/20">
                            <span className="w-2 h-2 bg-green-500 rounded-full mr-2 animate-pulse"></span>
                            Operational
                        </span>
                    </div>
                </header>

                <div className="glass-panel p-6 min-h-[calc(100vh-8rem)]">
                    <Outlet />
                </div>
            </main>
        </div>
    );
}

function NavLink({ to, icon, label, isOpen }) {
    return (
        <Link to={to} className="flex items-center p-3 text-gray-300 hover:bg-white/10 hover:text-white rounded-xl transition-all duration-200 group">
            <span className="group-hover:text-blue-400 transition-colors">{icon}</span>
            {isOpen && <span className="ml-3 font-medium">{label}</span>}
        </Link>
    );
}
