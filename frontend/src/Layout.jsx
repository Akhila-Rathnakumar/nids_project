import { Link, Outlet } from 'react-router-dom';
import { LayoutDashboard, Settings, ShieldAlert, LogOut, Menu } from 'lucide-react';
import { useState } from 'react';

export default function Layout() {
    const [sidebarOpen, setSidebarOpen] = useState(true);

    return (
        <div className="flex h-screen bg-gray-900 text-gray-100 font-sans">
            {/* Sidebar */}
            <aside className={`${sidebarOpen ? 'w-64' : 'w-20'} bg-gray-800 border-r border-gray-700 transition-all duration-300 flex flex-col`}>
                <div className="p-4 border-b border-gray-700 flex items-center justify-between">
                    <span className={`font-bold text-xl text-blue-500 ${!sidebarOpen && 'hidden'}`}>NIDS AI</span>
                    <button onClick={() => setSidebarOpen(!sidebarOpen)} className="p-1 hover:bg-gray-700 rounded">
                        <Menu size={20} />
                    </button>
                </div>

                <nav className="flex-1 p-4 space-y-2">
                    <NavLink to="/app/dashboard" icon={<LayoutDashboard size={20} />} label="Dashboard" isOpen={sidebarOpen} />
                    <NavLink to="/app/admin" icon={<Settings size={20} />} label="Admin Panel" isOpen={sidebarOpen} />
                    <NavLink to="/app/alerts" icon={<ShieldAlert size={20} />} label="Alerts" isOpen={sidebarOpen} />
                </nav>

                <div className="p-4 border-t border-gray-700">
                    <Link to="/" className="flex items-center w-full p-2 text-red-400 hover:bg-gray-700 rounded transition-colors" onClick={() => {
                        // Optional: Call logout API here if needed
                    }}>
                        <LogOut size={20} />
                        {sidebarOpen && <span className="ml-3">Logout</span>}
                    </Link>
                </div>
            </aside>

            {/* Main Content */}
            <main className="flex-1 overflow-auto">
                <header className="bg-gray-800 border-b border-gray-700 p-4 shadow-md sticky top-0 z-10">
                    <div className="flex items-center justify-between">
                        <h2 className="text-xl font-semibold">Network Monitor</h2>
                        <div className="flex items-center space-x-4">
                            <span className="text-sm text-gray-400">System Status:</span>
                            <span className="flex items-center text-green-400 text-sm font-medium">
                                <span className="w-2 h-2 bg-green-500 rounded-full mr-2 animate-pulse"></span>
                                Operational
                            </span>
                        </div>
                    </div>
                </header>

                <div className="p-6">
                    <Outlet />
                </div>
            </main>
        </div>
    );
}

function NavLink({ to, icon, label, isOpen }) {
    return (
        <Link to={to} className="flex items-center p-3 text-gray-300 hover:bg-gray-700 hover:text-white rounded-lg transition-colors group">
            <span className="group-hover:text-blue-400">{icon}</span>
            {isOpen && <span className="ml-3">{label}</span>}
        </Link>
    );
}
