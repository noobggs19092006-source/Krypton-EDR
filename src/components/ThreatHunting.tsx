import React, { useState, useRef } from 'react';
import { invoke } from '@tauri-apps/api/core';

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
  purple:  '#8b5cf6',
};

interface Threat {
  id: number; timestamp: string; threat_type: string; severity: number;
  file_path?: string; process_name?: string; description: string;
}

const EXAMPLE_QUERIES = [
  { label: 'Critical Threats', query: "SELECT * FROM threats WHERE severity >= 90" },
  { label: 'High Severity',    query: "SELECT * FROM threats WHERE severity >= 75" },
  { label: 'Recent 24h',       query: "SELECT * FROM threats WHERE timestamp >= NOW() - INTERVAL '24 hours'" },
  { label: 'Ransomware',       query: "SELECT * FROM threats WHERE threat_type = 'ransomware'" },
  { label: 'File Threats',     query: "SELECT * FROM threats WHERE file_path IS NOT NULL" },
];

const MOCK_HASHES = [
  'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2',
  'f0e9d8c7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a1f0e9',
  '2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4',
  'deadbeefcafebabe0123456789abcdef0123456789abcdef0123456789abcdef01',
  '9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d1e0f9a8b7',
  'c0ffee1234567890abcdef1234567890abcdef1234567890abcdef1234567890ab',
  '1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b',
  'fe80dc12345678901234567890abcdef1234567890abcdef1234567890abcdef12',
];

const HashCloud: React.FC = () => {
  const [pos] = useState(() => MOCK_HASHES.map(() => ({
    x: Math.random() * 80 + 5,
    y: Math.random() * 80 + 5,
    opacity: 0.04 + Math.random() * 0.06,
    dur: 10 + Math.random() * 14,
    delay: -Math.random() * 10,
  })));
  return (
    <div style={{ position: 'absolute', inset: 0, overflow: 'hidden', pointerEvents: 'none', zIndex: 0 }}>
      <style>{`@keyframes float { 0%,100% { transform:translateY(0); } 50% { transform:translateY(-10px); } }`}</style>
      {MOCK_HASHES.map((h, i) => (
        <div key={i} style={{ position: 'absolute', left: `${pos[i].x}%`, top: `${pos[i].y}%`, color: C.cyan, opacity: pos[i].opacity, fontSize: '10px', fontFamily: 'monospace', whiteSpace: 'nowrap', animation: `float ${pos[i].dur}s ${pos[i].delay}s infinite ease-in-out` }}>
          {h}
        </div>
      ))}
    </div>
  );
};

const sevCfg = (s: number) =>
  s >= 90 ? { label: 'CRITICAL', color: C.red    } :
  s >= 75 ? { label: 'HIGH',     color: C.orange  } :
  s >= 50 ? { label: 'MEDIUM',   color: C.purple  } :
            { label: 'LOW',      color: C.green   };

export const ThreatHunting: React.FC = () => {
  const [query, setQuery] = useState("SELECT * FROM threats WHERE severity >= 70");
  const [results, setResults] = useState<Threat[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [copied, setCopied] = useState<string | null>(null);
  const taRef = useRef<HTMLTextAreaElement>(null);

  const run = async () => {
    if (!query.trim()) return;
    setLoading(true); setError('');
    try { setResults(await invoke<Threat[]>('execute_hunting_query', { query })); }
    catch (e) { setError(String(e)); setResults([]); }
    finally { setLoading(false); }
  };

  const copy = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopied(id); setTimeout(() => setCopied(null), 2000);
  };

  const fmt = (ts: string) => { try { return new Date(ts).toLocaleTimeString('en-GB', { hour12: false }); } catch { return ts.slice(11, 16); } };

  return (
    <div style={{ position: 'relative', background: C.bg, minHeight: '100vh', fontFamily: "'Inter', system-ui, sans-serif", color: C.text, overflow: 'hidden' }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
        @keyframes float { 0%,100% { transform:translateY(0); } 50% { transform:translateY(-10px); } }
        @keyframes spin  { to { transform:rotate(360deg); } }
        @keyframes fadein { from { opacity:0; } to { opacity:1; } }
        * { box-sizing: border-box; }
      `}</style>
      <HashCloud />

      <div style={{ position: 'relative', zIndex: 1, padding: '20px 24px' }}>

        {/* Header */}
        <div style={{ marginBottom: '20px', paddingBottom: '16px', borderBottom: `1px solid ${C.border}` }}>
          <h1 style={{ fontSize: '18px', fontWeight: 800, color: C.text, marginBottom: '4px' }}>Threat Hunting</h1>
          <p style={{ color: C.muted, fontSize: '12px' }}>Query your threat intelligence database using SQL-like DSL syntax</p>
        </div>

        {/* Query Examples */}
        <div style={{ display: 'flex', gap: '6px', flexWrap: 'wrap', marginBottom: '14px' }}>
          {EXAMPLE_QUERIES.map(ex => (
            <button key={ex.label} onClick={() => { setQuery(ex.query); setResults([]); setError(''); }}
              style={{ background: C.surface2, border: `1px solid ${C.border}`, borderRadius: '4px', color: C.muted, padding: '4px 12px', fontSize: '11px', fontWeight: 600, cursor: 'pointer', fontFamily: 'inherit', letterSpacing: '0.3px', transition: 'all 0.15s' }}
              onMouseEnter={e => { (e.currentTarget as HTMLElement).style.borderColor = C.cyan + '55'; (e.currentTarget as HTMLElement).style.color = C.cyan; }}
              onMouseLeave={e => { (e.currentTarget as HTMLElement).style.borderColor = C.border; (e.currentTarget as HTMLElement).style.color = C.muted; }}
            >{ex.label}</button>
          ))}
        </div>

        {/* Editor */}
        <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', marginBottom: '14px', overflow: 'hidden' }}>
          {/* Window Chrome */}
          <div style={{ background: C.surface2, padding: '8px 14px', borderBottom: `1px solid ${C.border}`, display: 'flex', alignItems: 'center', gap: '6px' }}>
            <span style={{ width: '10px', height: '10px', borderRadius: '50%', background: '#ef4444' }} />
            <span style={{ width: '10px', height: '10px', borderRadius: '50%', background: '#f59e0b' }} />
            <span style={{ width: '10px', height: '10px', borderRadius: '50%', background: '#10b981' }} />
            <span style={{ color: C.muted, fontSize: '11px', marginLeft: '8px', fontFamily: 'monospace' }}>krypton://threat-intelligence/query</span>
            <span style={{ marginLeft: 'auto', color: C.muted, fontSize: '10px' }}>Ctrl+Enter to run</span>
          </div>

          <div style={{ display: 'flex' }}>
            <div style={{ padding: '12px 10px', color: '#374151', fontSize: '12px', fontFamily: 'monospace', lineHeight: '1.8', userSelect: 'none', borderRight: `1px solid ${C.border}`, minWidth: '32px', textAlign: 'right' }}>
              {query.split('\n').map((_, i) => <div key={i}>{i + 1}</div>)}
            </div>
            <textarea
              ref={taRef} value={query}
              onChange={e => setQuery(e.target.value)}
              onKeyDown={e => { if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) { e.preventDefault(); run(); } }}
              spellCheck={false}
              style={{ flex: 1, background: 'transparent', border: 'none', outline: 'none', color: C.cyan, fontFamily: "'Courier New', monospace", fontSize: '13px', lineHeight: '1.8', resize: 'vertical', minHeight: '72px', padding: '12px 16px', caretColor: C.cyan }}
            />
          </div>

          <div style={{ padding: '10px 14px', borderTop: `1px solid ${C.border}`, display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: C.surface2 }}>
            <p style={{ color: '#374151', fontSize: '10px', fontFamily: 'monospace' }}>
              Fields: <span style={{ color: C.cyan + '88' }}>id · threat_type · severity · file_path · process_name · description · timestamp</span>
            </p>
            <button onClick={run} disabled={loading || !query.trim()}
              style={{ background: loading ? C.surface : C.cyan, border: 'none', borderRadius: '5px', color: loading ? C.muted : '#000', padding: '7px 18px', fontWeight: 700, fontSize: '11px', letterSpacing: '0.8px', cursor: loading || !query.trim() ? 'not-allowed' : 'pointer', fontFamily: 'inherit', display: 'flex', alignItems: 'center', gap: '6px', opacity: !query.trim() ? 0.4 : 1, transition: 'all 0.2s' }}
            >
              {loading ? <span style={{ animation: 'spin 0.8s linear infinite', display: 'inline-block' }}>⟳</span> : '▶'}
              {loading ? 'EXECUTING...' : 'RUN QUERY'}
            </button>
          </div>
        </div>

        {/* Error */}
        {error && (
          <div style={{ background: '#ef444410', border: `1px solid #ef444430`, borderRadius: '6px', padding: '10px 14px', color: C.red, fontSize: '12px', marginBottom: '14px', fontFamily: 'monospace' }}>
            Syntax Error: {error}
          </div>
        )}

        {/* Results Table */}
        <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', overflow: 'hidden' }}>
          <div style={{ padding: '10px 14px', borderBottom: `1px solid ${C.border}`, display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: C.surface2 }}>
            <span style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px' }}>QUERY RESULTS</span>
            <span style={{ color: C.muted, fontSize: '10px', background: C.bg, border: `1px solid ${C.border}`, borderRadius: '4px', padding: '2px 8px' }}>
              {results.length} row{results.length !== 1 ? 's' : ''}
            </span>
          </div>

          {results.length === 0 && !loading && !error ? (
            <div style={{ textAlign: 'center', padding: '48px 0', color: C.muted }}>
              <p style={{ fontSize: '28px', marginBottom: '10px', opacity: 0.4 }}>⌕</p>
              <p style={{ fontSize: '13px', fontWeight: 600 }}>No results</p>
              <p style={{ fontSize: '11px', marginTop: '4px', opacity: 0.6 }}>Execute a query to begin threat hunting</p>
            </div>
          ) : (
            <div style={{ overflowX: 'auto', maxHeight: '400px', overflowY: 'auto' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px', animation: 'fadein 0.3s ease' }}>
                <thead style={{ position: 'sticky', top: 0 }}>
                  <tr style={{ borderBottom: `1px solid ${C.border}`, background: C.surface2 }}>
                    {['ID', 'THREAT', 'TYPE', 'SEVERITY', 'PATH / PROCESS', 'TIME'].map(h => (
                      <th key={h} style={{ padding: '8px 12px', color: C.muted, fontWeight: 600, letterSpacing: '0.8px', fontSize: '10px', textAlign: 'left', whiteSpace: 'nowrap' }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {results.map((t) => {
                    const sev = sevCfg(t.severity);
                    return (
                      <tr key={t.id}
                        style={{ borderBottom: `1px solid ${C.border}`, cursor: 'default', transition: 'background 0.1s' }}
                        onMouseEnter={e => (e.currentTarget as HTMLElement).style.background = C.surface2}
                        onMouseLeave={e => (e.currentTarget as HTMLElement).style.background = 'transparent'}
                      >
                        <td style={{ padding: '10px 12px', color: C.muted, fontFamily: 'monospace', fontSize: '11px' }}>THR-{String(t.id).padStart(5, '0')}</td>
                        <td style={{ padding: '10px 12px', color: C.text, fontWeight: 600 }}>{t.description}</td>
                        <td style={{ padding: '10px 12px' }}>
                          <span style={{ color: C.muted, background: C.surface2, border: `1px solid ${C.border}`, borderRadius: '3px', padding: '2px 7px', fontSize: '10px', fontWeight: 600, textTransform: 'uppercase' }}>{t.threat_type}</span>
                        </td>
                        <td style={{ padding: '10px 12px' }}>
                          <span style={{ color: sev.color, fontSize: '11px', fontWeight: 700 }}>{sev.label} · {t.severity}</span>
                        </td>
                        <td style={{ padding: '10px 12px', maxWidth: '220px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                            <span style={{ color: C.cyan + '99', fontFamily: 'monospace', fontSize: '11px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                              {t.file_path ?? t.process_name ?? '—'}
                            </span>
                            {(t.file_path ?? t.process_name) && (
                              <button onClick={() => copy(t.file_path ?? t.process_name ?? '', `${t.id}`)}
                                style={{ background: 'none', border: 'none', color: copied === `${t.id}` ? C.green : C.muted, cursor: 'pointer', fontSize: '12px', padding: '0 2px', flexShrink: 0 }}>
                                {copied === `${t.id}` ? '✓' : '⎘'}
                              </button>
                            )}
                          </div>
                        </td>
                        <td style={{ padding: '10px 12px', color: C.muted, fontFamily: 'monospace', fontSize: '11px' }}>{fmt(t.timestamp)}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};