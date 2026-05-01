import { useState, useEffect } from 'react';
import { useNavigate, Link, useLocation } from 'react-router-dom';
import axios from 'axios';
import { Lock, User, Eye, EyeOff, ArrowLeft } from 'lucide-react';

export default function Login() {
    const [username, setUsername] = useState('');
    const [password, setPassword] = useState('');
    const [rememberMe, setRememberMe] = useState(false);
    const [showPassword, setShowPassword] = useState(false);
    const [error, setError] = useState('');
    const [loading, setLoading] = useState(false);
    const [googleLoading, setGoogleLoading] = useState(false);
    const navigate = useNavigate();
    const location = useLocation();

    // Load remembered username on mount
    useEffect(() => {
        const remembered = localStorage.getItem('nids_remembered_username');
        if (remembered) {
            setUsername(remembered);
            setRememberMe(true);
        }
    }, []);

    useEffect(() => {
        const params = new URLSearchParams(location.search);
        const oauthError = params.get('error');
        if (oauthError) {
            setError(oauthError);
        }
    }, [location.search]);

    const handleLogin = async (e) => {
        e.preventDefault();
        setError('');
        setLoading(true);

        try {
            const res = await axios.post('/api/admin/login', {
                username,
                password,
                remember_me: rememberMe,
            }, { withCredentials: true });

            if (res.data.success) {
                // Store username in localStorage if remember me is checked
                if (rememberMe) {
                    localStorage.setItem('nids_remembered_username', username);
                } else {
                    localStorage.removeItem('nids_remembered_username');
                }
                navigate('/app/dashboard');
            }
        } catch (err) {
            if (err.response?.status === 401) {
                setError('Invalid username or password');
            } else if (err.response?.status === 400) {
                setError(err.response.data.error || 'Please fill in all fields');
            } else {
                setError('Login failed. Please check your connection.');
            }
        } finally {
            setLoading(false);
        }
    };

    const handleGoogleLogin = () => {
        setError('');
        setGoogleLoading(true);
        window.location.href = '/api/auth/google';
    };

    return (
        <div className="flex h-screen items-center justify-center bg-transparent px-4">
            {/* Back to Home button */}
            <Link
                to="/"
                className="absolute top-6 left-6 flex items-center space-x-2 text-gray-400 hover:text-white transition-colors group"
            >
                <span className="p-2 rounded-xl bg-white/5 border border-white/10 group-hover:bg-white/10 transition-colors">
                    <ArrowLeft size={18} />
                </span>
                <span className="text-sm font-medium">Back to Home</span>
            </Link>

            <div className="glass-panel w-full max-w-md p-10 relative overflow-hidden">
                {/* Top gradient accent */}
                <div className="absolute top-0 left-0 w-full h-1 bg-gradient-to-r from-blue-500 to-purple-500"></div>

                {/* Header */}
                <div className="text-center mb-10">
                    <div className="flex items-center justify-center mb-4">
                        <img src="/logo.png" alt="IntrusionX" className="h-20 w-auto object-contain" />
                    </div>
                    <h1 className="text-4xl font-black text-white text-glow mb-2">IntrusionX</h1>
                    <p className="text-blue-200/60 font-medium">Secure Admin Access</p>
                </div>

                {/* Error */}
                {error && (
                    <div className="mb-6 p-4 bg-red-500/10 border border-red-500/30 rounded-xl text-red-200 text-sm text-center flex items-center justify-center backdrop-blur-sm">
                        <span className="w-2 h-2 bg-red-500 rounded-full mr-2 animate-pulse shrink-0"></span>
                        {error}
                    </div>
                )}

                <form onSubmit={handleLogin} className="space-y-5">
                    {/* Username */}
                    <div>
                        <label className="block text-sm font-bold text-gray-300 mb-2 uppercase tracking-wide">Username</label>
                        <div className="relative">
                            <span className="absolute inset-y-0 left-0 pl-4 flex items-center text-gray-400">
                                <User size={18} />
                            </span>
                            <input
                                type="text"
                                value={username}
                                onChange={(e) => setUsername(e.target.value)}
                                className="w-full pl-11 pr-4 py-3 bg-black/20 border border-white/10 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent text-white placeholder-gray-500 outline-none transition-all hover:bg-black/30"
                                placeholder="Enter username"
                                autoComplete="username"
                                required
                            />
                        </div>
                    </div>

                    {/* Password */}
                    <div>
                        <label className="block text-sm font-bold text-gray-300 mb-2 uppercase tracking-wide">Password</label>
                        <div className="relative">
                            <span className="absolute inset-y-0 left-0 pl-4 flex items-center text-gray-400">
                                <Lock size={18} />
                            </span>
                            <input
                                type={showPassword ? 'text' : 'password'}
                                value={password}
                                onChange={(e) => setPassword(e.target.value)}
                                className="w-full pl-11 pr-12 py-3 bg-black/20 border border-white/10 rounded-xl focus:ring-2 focus:ring-blue-500 focus:border-transparent text-white placeholder-gray-500 outline-none transition-all hover:bg-black/30"
                                placeholder="Enter password"
                                autoComplete="current-password"
                                required
                            />
                            <button
                                type="button"
                                onClick={() => setShowPassword(!showPassword)}
                                className="absolute inset-y-0 right-0 pr-4 flex items-center text-gray-400 hover:text-gray-200 transition-colors"
                            >
                                {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                            </button>
                        </div>
                    </div>

                    {/* Remember Me */}
                    <div className="flex items-center justify-between">
                        <label className="flex items-center space-x-3 cursor-pointer group">
                            <div className="relative">
                                <input
                                    type="checkbox"
                                    checked={rememberMe}
                                    onChange={(e) => setRememberMe(e.target.checked)}
                                    className="sr-only"
                                />
                                <div
                                    className={`w-5 h-5 rounded border-2 flex items-center justify-center transition-all ${rememberMe
                                        ? 'bg-blue-500 border-blue-500'
                                        : 'bg-black/20 border-white/20 group-hover:border-white/40'
                                        }`}
                                >
                                    {rememberMe && (
                                        <svg className="w-3 h-3 text-white" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                                            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={3} d="M5 13l4 4L19 7" />
                                        </svg>
                                    )}
                                </div>
                            </div>
                            <span className="text-sm text-gray-400 group-hover:text-gray-300 transition-colors select-none">
                                Remember me for 30 days
                            </span>
                        </label>
                    </div>

                    {/* Sign In Button */}
                    <button
                        type="submit"
                        disabled={loading}
                        className="w-full bg-gradient-to-r from-blue-600 to-blue-500 hover:from-blue-500 hover:to-blue-400 disabled:from-blue-800 disabled:to-blue-700 disabled:cursor-not-allowed text-white font-bold py-3 px-4 rounded-xl transition-all shadow-lg hover:shadow-blue-500/25 transform hover:-translate-y-0.5 focus:ring-2 focus:ring-blue-500 focus:ring-offset-2 focus:ring-offset-gray-900 mt-2 flex items-center justify-center space-x-2"
                    >
                        {loading ? (
                            <>
                                <svg className="animate-spin h-5 w-5 text-white" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z"></path>
                                </svg>
                                <span>Signing in...</span>
                            </>
                        ) : (
                            <span>Sign In</span>
                        )}
                    </button>

                    <div className="relative py-1">
                        <div className="absolute inset-0 flex items-center">
                            <div className="w-full border-t border-white/10"></div>
                        </div>
                        <div className="relative flex justify-center">
                            <span className="bg-[#0b1120] px-3 text-xs font-semibold uppercase tracking-[0.2em] text-gray-500">
                                Or
                            </span>
                        </div>
                    </div>

                    <button
                        type="button"
                        onClick={handleGoogleLogin}
                        disabled={googleLoading}
                        className="w-full rounded-xl border border-white/10 bg-white/5 px-4 py-3 font-bold text-white transition-all hover:bg-white/10 disabled:cursor-not-allowed disabled:opacity-70 flex items-center justify-center space-x-3"
                    >
                        <svg className="h-5 w-5" viewBox="0 0 24 24" aria-hidden="true">
                            <path fill="#EA4335" d="M12 10.2v3.9h5.5c-.2 1.3-1.6 3.9-5.5 3.9-3.3 0-6-2.8-6-6.1s2.7-6.1 6-6.1c1.9 0 3.1.8 3.8 1.5l2.6-2.5C16.8 3.3 14.6 2.4 12 2.4 6.9 2.4 2.8 6.6 2.8 11.9S6.9 21.4 12 21.4c6.9 0 9.1-4.8 9.1-7.2 0-.5 0-.9-.1-1.3H12z" />
                            <path fill="#34A853" d="M2.8 11.9c0 1.7.6 3.4 1.8 4.7l3-2.3c-.4-.7-.7-1.5-.7-2.4s.2-1.7.7-2.4l-3-2.3c-1.2 1.3-1.8 3-1.8 4.7z" />
                            <path fill="#FBBC05" d="M12 21.4c2.6 0 4.8-.9 6.4-2.5l-3.1-2.4c-.8.6-1.8.9-3.3.9-2.5 0-4.7-1.7-5.4-4l-3 2.3c1.6 3.3 4.8 5.7 8.4 5.7z" />
                            <path fill="#4285F4" d="M18.4 18.9c1.9-1.8 2.7-4.3 2.7-6.8 0-.5 0-.9-.1-1.3H12v3.9h5.5c-.3 1.5-1.2 2.8-2.5 3.7l3.4 2.5z" />
                        </svg>
                        <span>{googleLoading ? 'Redirecting to Google...' : 'Login with Google'}</span>
                    </button>
                </form>

                {/* Footer */}
                <p className="text-center text-xs text-gray-600 mt-8">
                    AI-Powered Network Intrusion Detection System
                </p>
            </div>
        </div>
    );
}
