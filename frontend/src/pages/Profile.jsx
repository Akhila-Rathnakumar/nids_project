import { useState, useEffect } from 'react';
import axios from 'axios';
import { User, Mail, Lock, Save, Eye, EyeOff, CheckCircle, XCircle, Clock, Shield } from 'lucide-react';

export default function Profile() {
    const [user, setUser] = useState(null);
    const [loading, setLoading] = useState(true);

    // Profile form state
    const [displayName, setDisplayName] = useState('');
    const [email, setEmail] = useState('');
    const [profileMsg, setProfileMsg] = useState(null);
    const [profileLoading, setProfileLoading] = useState(false);

    // Password form state
    const [currentPassword, setCurrentPassword] = useState('');
    const [newPassword, setNewPassword] = useState('');
    const [confirmPassword, setConfirmPassword] = useState('');
    const [showCurrent, setShowCurrent] = useState(false);
    const [showNew, setShowNew] = useState(false);
    const [passwordMsg, setPasswordMsg] = useState(null);
    const [passwordLoading, setPasswordLoading] = useState(false);

    useEffect(() => {
        fetchProfile();
    }, []);

    const fetchProfile = async () => {
        try {
            const res = await axios.get('/api/admin/profile', { withCredentials: true });
            if (res.data.success) {
                const u = res.data.user;
                setUser(u);
                setDisplayName(u.display_name || u.username);
                setEmail(u.email || '');
            }
        } catch (err) {
            console.error('Failed to fetch profile:', err);
        } finally {
            setLoading(false);
        }
    };

    const handleProfileSave = async (e) => {
        e.preventDefault();
        setProfileMsg(null);
        setProfileLoading(true);
        try {
            const res = await axios.post('/api/admin/profile', {
                email,
                display_name: displayName,
            }, { withCredentials: true });

            if (res.data.success) {
                setUser(res.data.user);
                setProfileMsg({ type: 'success', text: 'Profile updated successfully!' });
            } else {
                setProfileMsg({ type: 'error', text: res.data.error || 'Update failed' });
            }
        } catch (err) {
            setProfileMsg({ type: 'error', text: err.response?.data?.error || 'Failed to update profile' });
        } finally {
            setProfileLoading(false);
        }
    };

    const handlePasswordSave = async (e) => {
        e.preventDefault();
        setPasswordMsg(null);

        if (newPassword !== confirmPassword) {
            setPasswordMsg({ type: 'error', text: 'New passwords do not match' });
            return;
        }
        if (newPassword.length < 6) {
            setPasswordMsg({ type: 'error', text: 'Password must be at least 6 characters' });
            return;
        }

        setPasswordLoading(true);
        try {
            const res = await axios.post('/api/admin/change-password', {
                current_password: currentPassword,
                new_password: newPassword,
                confirm_password: confirmPassword,
            }, { withCredentials: true });

            if (res.data.success) {
                setPasswordMsg({ type: 'success', text: 'Password changed successfully!' });
                setCurrentPassword('');
                setNewPassword('');
                setConfirmPassword('');
            } else {
                setPasswordMsg({ type: 'error', text: res.data.error || 'Failed to change password' });
            }
        } catch (err) {
            setPasswordMsg({ type: 'error', text: err.response?.data?.error || 'Failed to change password' });
        } finally {
            setPasswordLoading(false);
        }
    };

    const getInitials = (u) => {
        if (!u) return '?';
        const name = u.display_name || u.username || '?';
        return name.split(' ').map(n => n[0]).join('').slice(0, 2).toUpperCase();
    };

    if (loading) {
        return (
            <div className="flex items-center justify-center h-64">
                <div className="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-400"></div>
            </div>
        );
    }

    return (
        <div className="max-w-3xl mx-auto space-y-8">
            {/* Header */}
            <div>
                <h1 className="text-3xl font-black text-white text-glow">My Profile</h1>
                <p className="text-gray-400 mt-1">Manage your account settings and security</p>
            </div>

            {/* Profile Card */}
            <div className="glass-panel p-6 flex items-center space-x-6">
                <div className="w-20 h-20 rounded-2xl bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center text-white font-black text-2xl shrink-0 shadow-lg shadow-blue-500/20">
                    {getInitials(user)}
                </div>
                <div>
                    <h2 className="text-2xl font-bold text-white">{user?.display_name || user?.username}</h2>
                    <p className="text-gray-400">{user?.email}</p>
                    <div className="flex items-center space-x-1 mt-2 text-xs text-gray-500">
                        <Clock size={12} />
                        <span>Last login: {user?.last_login || 'Never'}</span>
                    </div>
                </div>
                <div className="ml-auto">
                    <div className="flex items-center space-x-2 text-green-400 bg-green-500/10 px-3 py-1.5 rounded-full border border-green-500/20 text-sm font-medium">
                        <Shield size={14} />
                        <span>Admin</span>
                    </div>
                </div>
            </div>

            {/* Edit Profile */}
            <div className="glass-panel p-8 space-y-6">
                <h3 className="text-lg font-bold text-blue-400 border-b border-white/10 pb-3 flex items-center space-x-2">
                    <User size={18} />
                    <span>Account Information</span>
                </h3>

                {profileMsg && (
                    <div className={`flex items-center space-x-2 p-3 rounded-xl text-sm ${profileMsg.type === 'success'
                            ? 'bg-green-500/10 border border-green-500/30 text-green-300'
                            : 'bg-red-500/10 border border-red-500/30 text-red-300'
                        }`}>
                        {profileMsg.type === 'success' ? <CheckCircle size={16} /> : <XCircle size={16} />}
                        <span>{profileMsg.text}</span>
                    </div>
                )}

                <form onSubmit={handleProfileSave} className="space-y-5">
                    <div>
                        <label className="block text-sm font-medium text-gray-400 mb-2">Username</label>
                        <input
                            type="text"
                            value={user?.username || ''}
                            disabled
                            className="w-full p-3 bg-black/10 border border-white/5 rounded-xl text-gray-500 cursor-not-allowed"
                        />
                        <p className="text-xs text-gray-600 mt-1">Username cannot be changed</p>
                    </div>

                    <div>
                        <label className="block text-sm font-medium text-gray-400 mb-2">Display Name</label>
                        <input
                            type="text"
                            value={displayName}
                            onChange={(e) => setDisplayName(e.target.value)}
                            className="w-full p-3 bg-black/20 border border-white/10 rounded-xl text-white focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all hover:bg-black/30 placeholder-gray-500"
                            placeholder="Your display name"
                        />
                    </div>

                    <div>
                        <label className="block text-sm font-medium text-gray-400 mb-2">
                            <span className="flex items-center space-x-1">
                                <Mail size={14} />
                                <span>Email Address</span>
                            </span>
                        </label>
                        <input
                            type="email"
                            value={email}
                            onChange={(e) => setEmail(e.target.value)}
                            className="w-full p-3 bg-black/20 border border-white/10 rounded-xl text-white focus:ring-2 focus:ring-blue-500 focus:border-transparent outline-none transition-all hover:bg-black/30 placeholder-gray-500"
                            placeholder="your@email.com"
                        />
                        <p className="text-xs text-gray-500 mt-1">
                            📧 NIDS alerts will be sent to this email address
                        </p>
                    </div>

                    <div className="flex justify-end">
                        <button
                            type="submit"
                            disabled={profileLoading}
                            className="flex items-center space-x-2 bg-gradient-to-r from-blue-600 to-blue-500 hover:from-blue-500 hover:to-blue-400 disabled:opacity-60 text-white px-6 py-2.5 rounded-xl font-bold shadow-lg hover:shadow-blue-500/20 transition-all hover:-translate-y-0.5"
                        >
                            {profileLoading ? (
                                <svg className="animate-spin h-4 w-4" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z"></path>
                                </svg>
                            ) : <Save size={16} />}
                            <span>{profileLoading ? 'Saving...' : 'Save Changes'}</span>
                        </button>
                    </div>
                </form>
            </div>

            {/* Change Password */}
            <div className="glass-panel p-8 space-y-6">
                <h3 className="text-lg font-bold text-purple-400 border-b border-white/10 pb-3 flex items-center space-x-2">
                    <Lock size={18} />
                    <span>Change Password</span>
                </h3>

                {passwordMsg && (
                    <div className={`flex items-center space-x-2 p-3 rounded-xl text-sm ${passwordMsg.type === 'success'
                            ? 'bg-green-500/10 border border-green-500/30 text-green-300'
                            : 'bg-red-500/10 border border-red-500/30 text-red-300'
                        }`}>
                        {passwordMsg.type === 'success' ? <CheckCircle size={16} /> : <XCircle size={16} />}
                        <span>{passwordMsg.text}</span>
                    </div>
                )}

                <form onSubmit={handlePasswordSave} className="space-y-5">
                    <PasswordField
                        label="Current Password"
                        value={currentPassword}
                        onChange={(e) => setCurrentPassword(e.target.value)}
                        show={showCurrent}
                        onToggle={() => setShowCurrent(!showCurrent)}
                        placeholder="Enter current password"
                        autoComplete="current-password"
                    />
                    <PasswordField
                        label="New Password"
                        value={newPassword}
                        onChange={(e) => setNewPassword(e.target.value)}
                        show={showNew}
                        onToggle={() => setShowNew(!showNew)}
                        placeholder="At least 6 characters"
                        autoComplete="new-password"
                    />
                    <div>
                        <label className="block text-sm font-medium text-gray-400 mb-2">Confirm New Password</label>
                        <input
                            type="password"
                            value={confirmPassword}
                            onChange={(e) => setConfirmPassword(e.target.value)}
                            className={`w-full p-3 bg-black/20 border rounded-xl text-white focus:ring-2 focus:border-transparent outline-none transition-all hover:bg-black/30 placeholder-gray-500 ${confirmPassword && newPassword !== confirmPassword
                                    ? 'border-red-500/50 focus:ring-red-500'
                                    : 'border-white/10 focus:ring-purple-500'
                                }`}
                            placeholder="Repeat new password"
                            autoComplete="new-password"
                        />
                        {confirmPassword && newPassword !== confirmPassword && (
                            <p className="text-xs text-red-400 mt-1">Passwords do not match</p>
                        )}
                    </div>

                    <div className="flex justify-end">
                        <button
                            type="submit"
                            disabled={passwordLoading}
                            className="flex items-center space-x-2 bg-gradient-to-r from-purple-600 to-purple-500 hover:from-purple-500 hover:to-purple-400 disabled:opacity-60 text-white px-6 py-2.5 rounded-xl font-bold shadow-lg hover:shadow-purple-500/20 transition-all hover:-translate-y-0.5"
                        >
                            {passwordLoading ? (
                                <svg className="animate-spin h-4 w-4" xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24">
                                    <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4"></circle>
                                    <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8v8H4z"></path>
                                </svg>
                            ) : <Lock size={16} />}
                            <span>{passwordLoading ? 'Changing...' : 'Change Password'}</span>
                        </button>
                    </div>
                </form>
            </div>

            {/* Info block — email alerts */}
            <div className="glass-panel p-5 flex items-start space-x-3 border border-blue-500/20 bg-blue-500/5">
                <Mail size={18} className="text-blue-400 mt-0.5 shrink-0" />
                <div>
                    <p className="text-sm font-semibold text-blue-300">Email Alert Destination</p>
                    <p className="text-xs text-gray-400 mt-1">
                        NIDS intrusion alerts will be delivered to <strong className="text-white">{user?.email || 'your profile email'}</strong>.
                        Update your email above to change where alerts are sent.
                        You can also toggle alerts in <a href="/app/settings" className="text-blue-400 underline">System Settings</a>.
                    </p>
                </div>
            </div>
        </div>
    );
}

function PasswordField({ label, value, onChange, show, onToggle, placeholder, autoComplete }) {
    return (
        <div>
            <label className="block text-sm font-medium text-gray-400 mb-2">{label}</label>
            <div className="relative">
                <input
                    type={show ? 'text' : 'password'}
                    value={value}
                    onChange={onChange}
                    className="w-full p-3 pr-12 bg-black/20 border border-white/10 rounded-xl text-white focus:ring-2 focus:ring-purple-500 focus:border-transparent outline-none transition-all hover:bg-black/30 placeholder-gray-500"
                    placeholder={placeholder}
                    autoComplete={autoComplete}
                    required
                />
                <button
                    type="button"
                    onClick={onToggle}
                    className="absolute inset-y-0 right-0 pr-4 flex items-center text-gray-400 hover:text-gray-200 transition-colors"
                >
                    {show ? <EyeOff size={16} /> : <Eye size={16} />}
                </button>
            </div>
        </div>
    );
}
