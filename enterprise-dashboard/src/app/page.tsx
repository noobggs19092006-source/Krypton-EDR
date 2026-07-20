"use client";

import { useState, useEffect } from 'react';
import { 
  Shield, Server, Activity, AlertTriangle,
  CheckCircle2, Lock, Globe, RefreshCw
} from 'lucide-react';
import { 
  AreaChart, Area, XAxis, YAxis, CartesianGrid, 
  Tooltip, ResponsiveContainer 
} from 'recharts';
import { fetchDashboardStats, type DashboardStats } from './api';

export default function EnterpriseDashboard() {
  const [activeTab, setActiveTab] = useState<'overview' | 'devices' | 'threats'>('overview');
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadStats = async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await fetchDashboardStats();
      setStats(data);
    } catch (e: any) {
      setError(e.message || 'Failed to load stats');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadStats();
    const interval = setInterval(loadStats, 10000);
    return () => clearInterval(interval);
  }, []);

  const endpoints = stats?.protectedEndpoints ?? 0;
  const threats = stats?.activeThreats ?? 0;
  const quarantined = stats?.filesQuarantined ?? 0;
  const modelSync = stats?.modelSyncRate ?? 0;
  const modelVer = stats?.modelVersion ?? '—';
  const chartData = stats?.threatActivity ?? [];
  const alerts = stats?.recentAlerts ?? [];

  return (
    <div className="min-h-screen bg-background text-text flex flex-col">
      {/* Top Navbar */}
      <nav className="h-16 border-b border-white/10 bg-surface flex items-center justify-between px-6 sticky top-0 z-50">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-primary/20 text-primary rounded-xl">
            <Lock size={20} />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight">Krypton Enterprise</h1>
          </div>
        </div>
        <div className="flex items-center gap-6">
          <div className="flex gap-4">
            {(['overview', 'devices', 'threats'] as const).map((tab) => (
              <button
                key={tab}
                onClick={() => setActiveTab(tab)}
                className={`px-3 py-1.5 text-sm font-medium rounded-lg transition-colors capitalize ${
                  activeTab === tab ? 'bg-white/10 text-white' : 'text-textMuted hover:text-white'
                }`}
              >
                {tab === 'overview' ? 'Overview' : tab === 'devices' ? 'Endpoints' : 'Global Threats'}
              </button>
            ))}
          </div>
          <button onClick={loadStats} className="p-2 text-textMuted hover:text-white transition-colors" title="Refresh">
            <RefreshCw size={18} className={loading ? 'animate-spin' : ''} />
          </button>
          <div className="h-8 w-8 bg-primary rounded-full flex items-center justify-center text-sm font-bold shadow-lg shadow-primary/20">
            AD
          </div>
        </div>
      </nav>

      {/* Main Content */}
      <main className="flex-1 p-8 max-w-7xl mx-auto w-full">
        {error && (
          <div className="bg-danger/10 border border-danger/30 text-danger px-4 py-3 rounded-xl text-sm mb-6">
            {error}
          </div>
        )}

        {/* Stats Row */}
        <div className="grid grid-cols-1 md:grid-cols-4 gap-6 mb-8">
          <StatCard
            label="Protected Endpoints"
            value={endpoints.toLocaleString()}
            icon={<Server size={20} className="text-primary" />}
            footer={loading ? 'Loading...' : `Sync: ${modelVer}`}
            gradient="from-primary/10"
          />
          <StatCard
            label="Active Threats"
            value={threats.toString()}
            icon={<AlertTriangle size={20} className="text-danger" />}
            footer={threats > 0 ? 'Requires attention' : 'All clear'}
            gradient="from-danger/10"
            danger={threats > 0}
          />
          <StatCard
            label="Files Quarantined"
            value={quarantined.toLocaleString()}
            icon={<Shield size={20} className="text-success" />}
            footer="Across all devices"
            gradient="from-success/10"
          />
          <StatCard
            label="Global Model Sync"
            value={`${modelSync}%`}
            icon={<Globe size={20} className="text-primary" />}
            footer={`Using ${modelVer}`}
            gradient="from-primary/10"
          />
        </div>

        {/* Charts & Tables */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 bg-surface p-6 rounded-2xl border border-white/5 shadow-lg">
            <h3 className="text-lg font-semibold mb-6 flex items-center gap-2">
              <Activity size={18} className="text-primary" />
              Threat Activity Overview
            </h3>
            <div className="h-72 w-full">
              {chartData.length > 0 ? (
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={chartData} margin={{ top: 10, right: 10, left: -20, bottom: 0 }}>
                    <defs>
                      <linearGradient id="colorThreats" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#ef4444" stopOpacity={0.3}/>
                        <stop offset="95%" stopColor="#ef4444" stopOpacity={0}/>
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#ffffff10" vertical={false} />
                    <XAxis dataKey="time" stroke="#94a3b8" fontSize={12} tickLine={false} axisLine={false} />
                    <YAxis stroke="#94a3b8" fontSize={12} tickLine={false} axisLine={false} />
                    <Tooltip 
                      contentStyle={{ backgroundColor: '#1f222d', border: '1px solid #ffffff10', borderRadius: '8px' }}
                      itemStyle={{ color: '#ef4444' }}
                    />
                    <Area type="monotone" dataKey="threats" stroke="#ef4444" strokeWidth={3} fillOpacity={1} fill="url(#colorThreats)" />
                  </AreaChart>
                </ResponsiveContainer>
              ) : (
                <div className="flex items-center justify-center h-full text-textMuted">No threat data available</div>
              )}
            </div>
          </div>

          <div className="bg-surface p-6 rounded-2xl border border-white/5 shadow-lg">
            <h3 className="text-lg font-semibold mb-6 flex items-center gap-2">
              <AlertTriangle size={18} className="text-warning" />
              Recent Alerts
            </h3>
            <div className="flex flex-col gap-4">
              {alerts.length === 0 && (
                <p className="text-textMuted text-sm text-center py-4">No recent alerts</p>
              )}
              {alerts.map((alert) => (
                <div key={alert.id} className="flex gap-3 items-start p-3 hover:bg-white/5 rounded-xl transition-colors cursor-pointer">
                  <div className={`mt-1 h-2 w-2 rounded-full shrink-0 ${
                    alert.severity === 'high' ? 'bg-danger animate-pulse' :
                    alert.severity === 'medium' ? 'bg-warning' : 'bg-success'
                  }`} />
                  <div>
                    <p className="text-sm font-medium">{alert.message}</p>
                    <p className="text-xs text-textMuted mt-1">{alert.host}</p>
                    <p className="text-xs text-textMuted mt-0.5">{alert.time}</p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </main>
    </div>
  );
}

function StatCard({ label, value, icon, footer, gradient, danger }: {
  label: string;
  value: string;
  icon: React.ReactNode;
  footer: string;
  gradient: string;
  danger?: boolean;
}) {
  return (
    <div className="bg-surface p-6 rounded-2xl border border-white/5 shadow-lg relative overflow-hidden group">
      <div className={`absolute inset-0 bg-gradient-to-br ${gradient} to-transparent opacity-0 group-hover:opacity-100 transition-opacity`} />
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-textMuted text-sm font-medium">{label}</h3>
        {icon}
      </div>
      <p className="text-3xl font-bold">{value}</p>
      <p className={`text-xs mt-2 flex items-center gap-1 ${danger ? 'text-danger' : 'text-textMuted'}`}>
        {danger && <Activity size={12} />}
        {footer}
      </p>
    </div>
  );
}
