import { useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, useLocation } from 'react-router-dom';
import axios from 'axios';
import Layout from './Layout';
import Dashboard from './pages/Dashboard';
import Home from './pages/Home';
import Login from './pages/Login';
import Profile from './pages/Profile';
import SuspiciousIPs from './pages/SuspiciousIPs';
import XAIExplainer from './pages/XAIExplainer';
import AdminDashboard from './pages/admin/AdminDashboard';
import AdminAlerts from './pages/admin/AdminAlerts';
import AdminSettings from './pages/admin/AdminSettings';

axios.defaults.withCredentials = true;

function SessionHeartbeat() {
  const location = useLocation();
  const isProtectedRoute = location.pathname.startsWith('/app');

  useEffect(() => {
    if (!isProtectedRoute) {
      return undefined;
    }

    let isMounted = true;

    const refreshSession = async () => {
      try {
        const res = await axios.post('/api/admin/session/refresh');
        if (!isMounted || !res?.data?.success) {
          return;
        }

        localStorage.setItem('session_active', 'true');
        if (res.data.user) {
          sessionStorage.setItem('user', JSON.stringify(res.data.user));
        }
      } catch {
        if (!isMounted) {
          return;
        }
        localStorage.removeItem('session_active');
        sessionStorage.removeItem('user');
        console.log('Session refresh failed');
      }
    };

    refreshSession();
    const heartbeat = setInterval(refreshSession, 5 * 60 * 1000);

    return () => {
      isMounted = false;
      clearInterval(heartbeat);
    };
  }, [isProtectedRoute]);

  return null;
}

function App() {
  return (
    <Router>
      <SessionHeartbeat />
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/login" element={<Login />} />

        {/* Protected App Routes — auth guard is inside Layout */}
        <Route path="/app" element={<Layout />}>
          <Route path="dashboard" element={<Dashboard />} />
          <Route path="admin" element={<AdminDashboard />} />
          <Route path="alerts" element={<AdminAlerts />} />
          <Route path="settings" element={<AdminSettings />} />
          <Route path="profile" element={<Profile />} />
          <Route path="suspicious-ips" element={<SuspiciousIPs />} />
          <Route path="explainer" element={<XAIExplainer />} />
        </Route>
      </Routes>
    </Router>
  );
}

export default App;
