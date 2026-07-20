import React, { useState, useEffect, useRef } from 'react';
import HeroCanvas from './HeroCanvas';
import { api, type DashboardStats } from '@/lib/api';
import '../krypton.css';

const Dashboard: React.FC = () => {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const pollIntervalRef = useRef<NodeJS.Timeout>();

  useEffect(() => {
    loadStats();
    pollIntervalRef.current = setInterval(() => {
      loadStats();
    }, 5000);

    return () => {
      if (pollIntervalRef.current) clearInterval(pollIntervalRef.current);
    };
  }, []);

  const loadStats = async () => {
    try {
      const result = await api.getDashboardStats();
      setStats(result);
      setLoading(false);
    } catch (error) {
      console.error('[v0] Failed to load dashboard stats:', error);
    }
  };

  const handleQuickScan = async () => {
    setScanning(true);
    try {
      await api.quickScan();
      await loadStats();
    } catch (error) {
      console.error('[v0] Quick scan failed:', error);
    } finally {
      setScanning(false);
    }
  };

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'var(--accent-red)';
      case 'high': return 'var(--accent-amber)';
      case 'medium': return 'var(--accent-violet)';
      case 'low': return 'var(--accent-green)';
      default: return 'var(--fg-muted)';
    }
  };

  const getSeverityLabel = (severity: string) => {
    return severity.charAt(0).toUpperCase() + severity.slice(1);
  };

  return (
    <div style={{ backgroundColor: 'var(--bg-base)', color: 'var(--fg-secondary)', minHeight: '100vh', position: 'relative' }}>
      <HeroCanvas />
      
      <div style={{ position: 'relative', zIndex: 2 }}>
        {/* Header */}
        <div style={{ 
          padding: '24px 32px',
          borderBottom: '1px solid var(--border-visible)',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          backdropFilter: 'blur(10px)',
          backgroundColor: 'rgba(10, 10, 10, 0.5)'
        }}>
          <div>
            <h1 style={{ 
              fontSize: '28px',
              fontWeight: 'bold',
              color: 'var(--fg-primary)',
              margin: '0 0 4px 0',
              letterSpacing: '-0.5px'
            }}>
              {stats?.threats_detected.toLocaleString() ?? '—'} Threats Detected
            </h1>
            <p style={{ color: 'var(--fg-muted)', margin: 0, fontSize: '13px' }}>
              Real-time monitoring active • ML:{stats?.ml_engine ?? '—'}
            </p>
          </div>
          <button
            onClick={handleQuickScan}
            disabled={scanning}
            style={{
              padding: '12px 24px',
              backgroundColor: 'var(--accent-cyan)',
              color: 'var(--bg-deep)',
              border: 'none',
              borderRadius: '6px',
              fontWeight: '600',
              fontSize: '14px',
              cursor: scanning ? 'not-allowed' : 'pointer',
              opacity: scanning ? 0.7 : 1,
              transition: 'all 0.2s ease',
              boxShadow: '0 0 20px rgba(0, 255, 234, 0.3)',
              letterSpacing: '0.5px'
            }}
            onMouseEnter={(e) => {
              if (!scanning) {
                (e.target as HTMLButtonElement).style.boxShadow = '0 0 30px rgba(0, 255, 234, 0.5)';
                (e.target as HTMLButtonElement).style.transform = 'scale(1.02)';
              }
            }}
            onMouseLeave={(e) => {
              (e.target as HTMLButtonElement).style.boxShadow = '0 0 20px rgba(0, 255, 234, 0.3)';
              (e.target as HTMLButtonElement).style.transform = 'scale(1)';
            }}
          >
            {scanning ? '⟳ Scanning...' : '🛡️ Quick Scan'}
          </button>
        </div>

        {/* Hero Stats */}
        <div style={{ padding: '32px', maxWidth: '1440px' }}>
          <div style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))',
            gap: '16px',
            marginBottom: '32px'
          }}>
            {/* Threats Detected */}
            <div className="glass" style={{
              padding: '24px',
              borderLeft: '4px solid var(--accent-red)',
              animation: 'slide-up 0.5s ease-out'
            }}>
              <p style={{ color: 'var(--fg-muted)', fontSize: '11px', margin: '0 0 12px 0', textTransform: 'uppercase', letterSpacing: '1px' }}>
                Threats Detected
              </p>
              <p style={{ 
                fontSize: '36px',
                fontWeight: 'bold',
                color: 'var(--accent-red)',
                margin: 0,
                fontFamily: '"JetBrains Mono", monospace'
              }}>
                {loading ? '—' : stats?.threats_detected.toLocaleString()}
              </p>
            </div>

            {/* Quarantined */}
            <div className="glass" style={{
              padding: '24px',
              borderLeft: '4px solid var(--accent-green)',
              animation: 'slide-up 0.5s ease-out 0.1s backwards'
            }}>
              <p style={{ color: 'var(--fg-muted)', fontSize: '11px', margin: '0 0 12px 0', textTransform: 'uppercase', letterSpacing: '1px' }}>
                Quarantined
              </p>
              <p style={{ 
                fontSize: '36px',
                fontWeight: 'bold',
                color: 'var(--accent-green)',
                margin: 0,
                fontFamily: '"JetBrains Mono", monospace'
              }}>
                {loading ? '—' : stats?.quarantined.toLocaleString()}
              </p>
            </div>

            {/* Active Hunts */}
            <div className="glass" style={{
              padding: '24px',
              borderLeft: '4px solid var(--accent-amber)',
              animation: 'slide-up 0.5s ease-out 0.2s backwards'
            }}>
              <p style={{ color: 'var(--fg-muted)', fontSize: '11px', margin: '0 0 12px 0', textTransform: 'uppercase', letterSpacing: '1px' }}>
                Active Hunts
              </p>
              <p style={{ 
                fontSize: '36px',
                fontWeight: 'bold',
                color: 'var(--accent-amber)',
                margin: 0,
                fontFamily: '"JetBrains Mono", monospace'
              }}>
                {loading ? '—' : stats?.active_hunts}
              </p>
            </div>

            {/* ML Engine */}
            <div className="glass" style={{
              padding: '24px',
              borderLeft: '4px solid var(--accent-violet)',
              animation: 'slide-up 0.5s ease-out 0.3s backwards'
            }}>
              <p style={{ color: 'var(--fg-muted)', fontSize: '11px', margin: '0 0 12px 0', textTransform: 'uppercase', letterSpacing: '1px' }}>
                ML Engine
              </p>
              <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{
                  display: 'inline-block',
                  width: '10px',
                  height: '10px',
                  backgroundColor: 'var(--accent-green)',
                  borderRadius: '50%',
                  animation: 'pulse-glow 2s ease-in-out infinite',
                  boxShadow: '0 0 10px var(--accent-green)'
                }} />
                <span style={{ color: 'var(--fg-primary)', fontWeight: '600', fontSize: '14px' }}>
                  {loading ? '—' : stats?.ml_engine}
                </span>
              </div>
            </div>
          </div>

          {/* Charts Section */}
          <div style={{
            display: 'grid',
            gridTemplateColumns: '2fr 1fr',
            gap: '16px',
            marginBottom: '32px'
          }}>
            {/* Threat Trend Chart */}
            <div className="glass-lg" style={{ padding: '24px' }}>
              <h3 style={{ 
                fontSize: '13px',
                fontWeight: '600',
                color: 'var(--fg-primary)',
                margin: '0 0 16px 0',
                textTransform: 'uppercase',
                letterSpacing: '1px',
                display: 'flex',
                alignItems: 'center',
                gap: '8px'
              }}>
                <span style={{ color: 'var(--accent-cyan)' }}>📈</span> Threat Trend (live)
              </h3>
              <div style={{
                height: '200px',
                backgroundColor: 'var(--bg-base)',
                borderRadius: '4px',
                border: '1px solid var(--border-subtle)',
                display: 'flex',
                alignItems: 'flex-end',
                justifyContent: 'space-around',
                padding: '16px',
                gap: '4px'
              }}>
                {stats?.threat_trend?.slice(-24).map((point, idx) => {
                  const maxCount = Math.max(...(stats.threat_trend?.map(p => p.count) ?? [1]));
                  const height = Math.max((point.count / maxCount) * 100, 5);
                  return (
                    <div
                      key={idx}
                      style={{
                        flex: 1,
                        height: `${height}%`,
                        backgroundColor: point.count > 500 ? 'var(--accent-red)' : 'var(--accent-cyan)',
                        borderRadius: '2px',
                        opacity: 0.85,
                        transition: 'all 0.2s ease',
                        cursor: 'pointer',
                        border: '1px solid rgba(0, 255, 234, 0.2)'
                      }}
                      onMouseEnter={(e) => {
                        (e.target as HTMLDivElement).style.opacity = '1';
                      }}
                      onMouseLeave={(e) => {
                        (e.target as HTMLDivElement).style.opacity = '0.85';
                      }}
                      title={`${point.count} threats`}
                    />
                  );
                })}
              </div>
            </div>

            {/* Severity Breakdown */}
            <div className="glass-lg" style={{ padding: '24px' }}>
              <h3 style={{ 
                fontSize: '13px',
                fontWeight: '600',
                color: 'var(--fg-primary)',
                margin: '0 0 16px 0',
                textTransform: 'uppercase',
                letterSpacing: '1px',
                display: 'flex',
                alignItems: 'center',
                gap: '8px'
              }}>
                <span style={{ color: 'var(--accent-amber)' }}>⚠️</span> Severity Breakdown
              </h3>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                {[
                  { label: 'Critical', count: stats?.severity_breakdown.critical ?? 0, color: 'var(--accent-red)' },
                  { label: 'High', count: stats?.severity_breakdown.high ?? 0, color: 'var(--accent-amber)' },
                  { label: 'Medium', count: stats?.severity_breakdown.medium ?? 0, color: 'var(--accent-violet)' },
                  { label: 'Low', count: stats?.severity_breakdown.low ?? 0, color: 'var(--accent-green)' }
                ].map((item) => (
                  <div key={item.label} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ display: 'flex', alignItems: 'center', gap: '8px', fontSize: '13px' }}>
                      <span style={{
                        width: '8px',
                        height: '8px',
                        backgroundColor: item.color,
                        borderRadius: '2px',
                        boxShadow: `0 0 8px ${item.color}`
                      }} />
                      {item.label}
                    </span>
                    <span style={{ color: item.color, fontWeight: '600', fontSize: '14px', fontFamily: '"JetBrains Mono", monospace' }}>
                      {item.count}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          </div>

          {/* Recent Activity */}
          <div className="glass-lg" style={{ padding: '24px' }}>
            <h3 style={{ 
              fontSize: '13px',
              fontWeight: '600',
              color: 'var(--fg-primary)',
              margin: '0 0 16px 0',
              textTransform: 'uppercase',
              letterSpacing: '1px',
              display: 'flex',
              alignItems: 'center',
              gap: '8px'
            }}>
              <span style={{ color: 'var(--accent-amber)' }}>🛡️</span> Recent Activity
            </h3>
            <div style={{ 
              maxHeight: '400px',
              overflowY: 'auto',
              display: 'flex',
              flexDirection: 'column',
              gap: '8px'
            }}>
              {loading ? (
                <p style={{ color: 'var(--fg-muted)' }}>Loading activity...</p>
              ) : stats?.recent_threats && stats.recent_threats.length > 0 ? (
                stats.recent_threats.slice(0, 15).map((threat) => (
                  <div
                    key={threat.id}
                    style={{
                      padding: '12px',
                      backgroundColor: 'var(--bg-hover)',
                      borderRadius: '4px',
                      borderLeft: `4px solid ${getSeverityColor(threat.severity)}`,
                      transition: 'all 0.2s ease',
                      cursor: 'pointer'
                    }}
                    onMouseEnter={(e) => {
                      (e.currentTarget as HTMLDivElement).style.backgroundColor = 'var(--border-visible)';
                    }}
                    onMouseLeave={(e) => {
                      (e.currentTarget as HTMLDivElement).style.backgroundColor = 'var(--bg-hover)';
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start' }}>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <p style={{ 
                          margin: '0 0 4px 0',
                          color: 'var(--fg-primary)',
                          fontWeight: '500',
                          fontSize: '13px'
                        }}>
                          {threat.name}
                        </p>
                        <p style={{ margin: '0', fontSize: '12px', color: 'var(--fg-muted)' }}>
                          {threat.type} • {threat.file_path || 'Unknown'}
                        </p>
                      </div>
                      <span style={{ 
                        padding: '3px 10px',
                        backgroundColor: getSeverityColor(threat.severity),
                        color: 'var(--bg-deep)',
                        borderRadius: '3px',
                        fontSize: '10px',
                        fontWeight: '700',
                        textTransform: 'uppercase',
                        whiteSpace: 'nowrap',
                        marginLeft: '8px',
                        boxShadow: `0 0 10px ${getSeverityColor(threat.severity)}`,
                        letterSpacing: '0.5px'
                      }}>
                        {getSeverityLabel(threat.severity)}
                      </span>
                    </div>
                  </div>
                ))
              ) : (
                <div style={{ 
                  textAlign: 'center', 
                  padding: '32px 16px',
                  color: 'var(--accent-green)'
                }}>
                  ✓ No threats detected
                </div>
              )}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Dashboard;