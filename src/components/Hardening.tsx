import React, { useEffect, useState, useCallback } from 'react';
import { invoke } from '@tauri-apps/api/core';

interface Recommendation {
  id: string;
  name: string;
  description: string;
  status: 'passed' | 'failed';
}
interface HardeningResponse {
  recommendations: Recommendation[];
}

const C = {
  bg:      '#0b0f19',
  surface: '#111827',
  surface2:'#0f1623',
  border:  '#1e293b',
  text:    '#f1f5f9',
  muted:   '#64748b',
  cyan:    '#06b6d4',
  green:   '#10b981',
  red:     '#ef4444',
  orange:  '#f97316',
  yellow:  '#f59e0b',
};

export const Hardening: React.FC = () => {
  const [recommendations, setRecommendations] = useState<Recommendation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [scanning, setScanning] = useState(false);
  const [scanProgress, setScanProgress] = useState(0);

  const fetchRecommendations = useCallback(async () => {
    setLoading(true);
    try {
      const data = await invoke<HardeningResponse>('get_hardening_recommendations');
      setRecommendations(data.recommendations);
      setError('');
    } catch (e) { setError(String(e)); }
    finally { setLoading(false); }
  }, []);

  useEffect(() => { fetchRecommendations(); }, [fetchRecommendations]);

  const handleRescan = () => {
    setScanning(true);
    setScanProgress(0);
    const interval = setInterval(() => {
      setScanProgress(p => {
        if (p >= 100) {
          clearInterval(interval);
          setScanning(false);
          fetchRecommendations();
          return 100;
        }
        return p + 4;
      });
    }, 80);
  };

  const passed = recommendations.filter(r => r.status === 'passed').length;
  const failed = recommendations.filter(r => r.status === 'failed').length;
  const total = recommendations.length;
  const score = total > 0 ? Math.round((passed / total) * 100) : 0;

  const scoreColor = score >= 80 ? C.green : score >= 60 ? C.yellow : C.red;
  const scoreLabel = score >= 80 ? 'SECURE' : score >= 60 ? 'AT RISK' : 'CRITICAL';

  return (
    <div style={{ background: C.bg, minHeight: '100vh', fontFamily: "'Inter', system-ui, sans-serif", padding: '24px', color: C.text }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&display=swap');
        @keyframes spin { to { transform: rotate(360deg); } }
        @keyframes fade-in { from { opacity:0; transform:translateY(8px); } to { opacity:1; transform:translateY(0); } }
        .harden-card { background: ${C.surface}; border: 1px solid ${C.border}; border-radius: 8px; transition: background 0.2s; }
        .harden-card:hover { background: ${C.surface2}; }
      `}</style>

      <div style={{ maxWidth: '1100px', margin: '0 auto' }}>

        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '24px', paddingBottom: '16px', borderBottom: `1px solid ${C.border}` }}>
          <div>
            <h1 style={{ color: C.text, fontSize: '18px', fontWeight: 800, marginBottom: '4px' }}>System Hardening</h1>
            <p style={{ color: C.muted, fontSize: '12px', margin: 0 }}>Analyze and reduce your attack surface</p>
          </div>
          <button
            onClick={handleRescan}
            disabled={loading || scanning}
            style={{
              background: scanning ? C.surface2 : C.cyan,
              border: 'none',
              borderRadius: '6px',
              color: scanning ? C.muted : '#000',
              padding: '7px 16px',
              fontWeight: 700,
              fontSize: '11px',
              letterSpacing: '0.8px',
              cursor: loading || scanning ? 'not-allowed' : 'pointer',
              fontFamily: 'inherit',
              display: 'flex',
              alignItems: 'center',
              gap: '6px',
              transition: 'all 0.2s',
            }}
          >
            {scanning && <span style={{ display: 'inline-block', animation: 'spin 0.8s linear infinite' }}>⟳</span>}
            {scanning ? 'SCANNING...' : '▶ RESCAN SYSTEM'}
          </button>
        </div>

        {/* Score Summary Row */}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '16px', marginBottom: '24px' }}>

          {/* Big Score Card */}
          <div className="harden-card" style={{ padding: '24px', gridColumn: '1', position: 'relative', overflow: 'hidden' }}>
            <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: '2px', background: scoreColor, opacity: 0.8 }} />
            <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '12px' }}>SECURITY SCORE</p>
            <div style={{ display: 'flex', alignItems: 'flex-end', gap: '8px', marginBottom: '8px' }}>
              <span style={{ color: scoreColor, fontSize: '42px', fontWeight: 900, fontFamily: 'monospace', lineHeight: 1 }}>{score}</span>
              <span style={{ color: scoreColor, fontSize: '16px', fontWeight: 700, paddingBottom: '6px' }}>%</span>
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span style={{ background: `${scoreColor}15`, color: scoreColor, border: `1px solid ${scoreColor}30`, borderRadius: '4px', padding: '2px 8px', fontSize: '10px', fontWeight: 800, letterSpacing: '1px' }}>
                {scoreLabel}
              </span>
            </div>

            {/* Progress Bar */}
            {scanning && (
              <div style={{ marginTop: '16px' }}>
                <div style={{ height: '4px', background: C.surface2, borderRadius: '2px', overflow: 'hidden' }}>
                  <div style={{ width: `${scanProgress}%`, height: '100%', background: C.cyan, borderRadius: '2px', transition: 'width 0.1s', boxShadow: `0 0 6px ${C.cyan}` }} />
                </div>
                <p style={{ color: C.muted, fontSize: '10px', marginTop: '6px', fontFamily: 'monospace' }}>Scanning... {scanProgress}%</p>
              </div>
            )}
          </div>

          {/* Passed counts */}
          <div className="harden-card" style={{ padding: '24px', position: 'relative', overflow: 'hidden' }}>
            <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: '2px', background: C.green, opacity: 0.8 }} />
            <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '12px' }}>CHECKS PASSED</p>
            <p style={{ color: C.green, fontSize: '38px', fontWeight: 900, fontFamily: 'monospace', lineHeight: 1, marginBottom: '8px' }}>{passed}</p>
            <p style={{ color: C.muted, fontSize: '11px' }}>of {total} checks</p>
          </div>

          {/* Failed counts */}
          <div className="harden-card" style={{ padding: '24px', position: 'relative', overflow: 'hidden' }}>
            <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: '2px', background: C.red, opacity: 0.8 }} />
            <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '12px' }}>ISSUES FOUND</p>
            <p style={{ color: C.red, fontSize: '38px', fontWeight: 900, fontFamily: 'monospace', lineHeight: 1, marginBottom: '8px' }}>{failed}</p>
            <p style={{ color: C.muted, fontSize: '11px' }}>require attention</p>
          </div>
        </div>

        {/* Score bar visual */}
        <div className="harden-card" style={{ padding: '20px', marginBottom: '24px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '8px' }}>
            <span style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px' }}>HARDENING PROGRESS</span>
            <span style={{ color: scoreColor, fontSize: '11px', fontWeight: 700, fontFamily: 'monospace' }}>{score}%</span>
          </div>
          <div style={{ height: '6px', background: C.surface2, borderRadius: '3px', overflow: 'hidden' }}>
            <div style={{ width: `${score}%`, height: '100%', background: scoreColor, borderRadius: '3px', boxShadow: `0 0 8px ${scoreColor}66`, transition: 'width 1s ease' }} />
          </div>
          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '6px' }}>
            <span style={{ color: C.red, fontSize: '10px' }}>CRITICAL</span>
            <span style={{ color: C.yellow, fontSize: '10px' }}>AT RISK</span>
            <span style={{ color: C.green, fontSize: '10px' }}>SECURE</span>
          </div>
        </div>

        {/* Error */}
        {error && (
          <div style={{ background: '#ef444415', border: '1px solid #ef444430', borderRadius: '8px', padding: '12px 16px', color: C.red, fontSize: '12px', marginBottom: '16px', fontFamily: 'monospace' }}>
            ⚠ {error}
          </div>
        )}

        {/* Loading */}
        {loading ? (
          <div style={{ textAlign: 'center', padding: '64px 0' }}>
            <div style={{ width: '32px', height: '32px', border: `2px solid ${C.cyan}`, borderTopColor: 'transparent', borderRadius: '50%', animation: 'spin 0.8s linear infinite', margin: '0 auto 12px' }} />
            <p style={{ color: C.muted, fontSize: '12px', fontFamily: 'monospace' }}>Analyzing system security posture...</p>
          </div>
        ) : (
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', animation: 'fade-in 0.4s ease' }}>
            {recommendations.map(rec => {
              const isPassed = rec.status === 'passed';
              return (
                <div
                  key={rec.id}
                  className="harden-card"
                  style={{
                    padding: '16px',
                    display: 'flex',
                    gap: '14px',
                    alignItems: 'flex-start',
                    cursor: 'default',
                    borderLeft: `3px solid ${isPassed ? C.green : C.red}`,
                  }}
                >
                  <div style={{
                    width: '32px', height: '32px', flexShrink: 0, borderRadius: '6px',
                    background: isPassed ? '#10b98115' : '#ef444415',
                    display: 'flex', alignItems: 'center', justifyContent: 'center',
                    fontSize: '14px', color: isPassed ? C.green : C.red,
                  }}>
                    {isPassed ? '✓' : '✗'}
                  </div>
                  <div style={{ flex: 1 }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '4px' }}>
                      <h3 style={{ color: C.text, fontWeight: 700, fontSize: '13px', margin: 0 }}>{rec.name}</h3>
                      <span style={{
                        color: isPassed ? C.green : C.red,
                        background: isPassed ? '#10b98115' : '#ef444415',
                        border: `1px solid ${isPassed ? '#10b98130' : '#ef444430'}`,
                        borderRadius: '4px', padding: '2px 8px', fontSize: '9px', fontWeight: 800, letterSpacing: '1px',
                      }}>
                        {isPassed ? 'PASS' : 'FAIL'}
                      </span>
                    </div>
                    <p style={{ color: C.muted, fontSize: '11px', margin: '0 0 10px' }}>{rec.description}</p>
                    {!isPassed && (
                      <button style={{
                        background: 'transparent', border: `1px solid ${C.border}`, borderRadius: '4px',
                        color: C.muted, padding: '4px 10px', fontSize: '10px', fontWeight: 600, cursor: 'pointer',
                        fontFamily: 'inherit', letterSpacing: '0.5px', transition: 'all 0.2s',
                      }}
                      onMouseEnter={e => { (e.currentTarget as HTMLElement).style.borderColor = '#ef444455'; (e.currentTarget as HTMLElement).style.color = C.red; }}
                      onMouseLeave={e => { (e.currentTarget as HTMLElement).style.borderColor = C.border; (e.currentTarget as HTMLElement).style.color = C.muted; }}>
                        FIX ISSUE →
                      </button>
                    )}
                  </div>
                </div>
              );
            })}

            {recommendations.length === 0 && (
              <div style={{ gridColumn: '1/-1', textAlign: 'center', padding: '48px 0', color: C.muted, background: C.surface, borderRadius: '8px', border: `1px solid ${C.border}` }}>
                <div style={{ fontSize: '28px', marginBottom: '10px', opacity: 0.4 }}>◈</div>
                <p style={{ fontSize: '12px' }}>No recommendations available</p>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};