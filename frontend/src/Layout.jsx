import { useState, useEffect } from 'react';
import { Link, Outlet, useNavigate } from 'react-router-dom';
import { LayoutDashboard, Settings, ShieldAlert, LogOut, Menu, User, Search, Ban } from 'lucide-react';
import axios from 'axios';

export default function Layout() {
    const [sidebarOpen, setSidebarOpen] = useState(true);
    const [currentUser, setCurrentUser] = useState(null);
    const navigate = useNavigate();

    useEffect(() => {
        const fetchUser = async () => {
            try {
                const res = await axios.get('/api/admin/me', { withCredentials: true });
                if (res.data.success) {
                    setCurrentUser(res.data.user);
                } else {
                    navigate('/login');
                }
            } catch {
                navigate('/login');
            }
        };
        fetchUser();
    }, [navigate]);

    const handleLogout = async () => {
        try {
            await axios.post('/api/admin/logout', {}, { withCredentials: true });
        } catch {
            // ignore, still redirect
        }
        localStorage.removeItem('nids_remembered_username');
        navigate('/login');
    };

    const getInitials = (user) => {
        if (!user) return '?';
        const name = user.display_name || user.username || '?';
        return name.split(' ').map((part) => part[0]).join('').slice(0, 2).toUpperCase();
    };

    return (
        <div className="flex h-screen bg-transparent text-gray-100 font-sans overflow-hidden">
            <aside className={`${sidebarOpen ? 'w-64' : 'w-20'} glass-panel border-r border-white/[0.07] flex flex-col m-4 mr-0 rounded-2xl transition-all duration-300`}>
                <div className="px-4 py-5 border-b border-white/[0.07] flex items-center justify-between min-h-[76px]">
                    {sidebarOpen ? (
                        <img src="/logo.png" alt="IntrusionX" className="h-12 w-auto object-contain" />
                    ) : (
                        <img src="/logo.png" alt="IntrusionX" className="h-9 w-9 object-contain rounded-xl" />
                    )}
                    <button onClick={() => setSidebarOpen(!sidebarOpen)} className="p-1 hover:bg-white/10 rounded-lg transition-colors ml-2 shrink-0">
                        <Menu size={20} />
                    </button>
                </div>

                <nav className="flex-1 p-3 space-y-1">
                    <NavLink to="/app/dashboard" icon={<LayoutDashboard size={20} />} label="Dashboard" isOpen={sidebarOpen} />
                    <NavLink to="/app/admin" icon={<Settings size={20} />} label="Admin Panel" isOpen={sidebarOpen} />
                    <NavLink to="/app/alerts" icon={<ShieldAlert size={20} />} label="Alerts" isOpen={sidebarOpen} />
                    <NavLink to="/app/suspicious-ips" icon={<Ban size={20} />} label="Security Watchlist" isOpen={sidebarOpen} />
                    <NavLink to="/app/explainer" icon={<Search size={20} />} label="AI Explainer" isOpen={sidebarOpen} />
                    <NavLink to="/app/profile" icon={<User size={20} />} label="My Profile" isOpen={sidebarOpen} />
                </nav>

                <div className="p-4 border-t border-white/10 space-y-3">
                    {currentUser && sidebarOpen && (
                        <Link to="/app/profile" className="flex items-center space-x-3 p-2 rounded-xl hover:bg-white/10 transition-colors group">
                            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center text-white font-bold text-sm shrink-0">
                                {getInitials(currentUser)}
                            </div>
                            <div className="min-w-0">
                                <p className="text-sm font-semibold text-white truncate">
                                    {currentUser.display_name || currentUser.username}
                                </p>
                                <p className="text-xs text-gray-400 truncate">{currentUser.email}</p>
                            </div>
                        </Link>
                    )}
                    {currentUser && !sidebarOpen && (
                        <Link to="/app/profile" className="flex items-center justify-center">
                            <div className="w-9 h-9 rounded-xl bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center text-white font-bold text-sm">
                                {getInitials(currentUser)}
                            </div>
                        </Link>
                    )}
                    <button
                        onClick={handleLogout}
                        className="flex items-center w-full p-2 text-red-400 hover:bg-white/10 hover:text-red-300 rounded-lg transition-colors"
                    >
                        <LogOut size={20} className="shrink-0" />
                        {sidebarOpen && <span className="ml-3 font-medium">Logout</span>}
                    </button>
                </div>
            </aside>

            <main className="flex-1 overflow-auto p-5">
                <header className="glass-panel px-6 py-4 mb-8 flex items-center justify-between sticky top-0 z-20">
                    <h2 className="text-xl font-semibold text-white/90">IntrusionX</h2>
                    <div className="flex items-center space-x-4">
                        <span className="text-sm text-gray-400">System Status:</span>
                        <span className="flex items-center text-green-400 text-sm font-medium bg-green-500/10 px-3 py-1 rounded-full border border-green-500/20">
                            <span className="w-2 h-2 bg-green-500 rounded-full mr-2 animate-pulse"></span>
                            Operational
                        </span>
                        {currentUser && (
                            <Link to="/app/profile" className="flex items-center space-x-2 hover:opacity-80 transition-opacity ml-2">
                                <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center text-white font-bold text-xs">
                                    {getInitials(currentUser)}
                                </div>
                                <span className="text-sm text-gray-300 hidden md:block">{currentUser.display_name || currentUser.username}</span>
                            </Link>
                        )}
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
            <span className="group-hover:text-blue-400 transition-colors shrink-0">{icon}</span>
            {isOpen && <span className="ml-3 font-medium">{label}</span>}
        </Link>
    );
}
