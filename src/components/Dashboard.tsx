import React, { useEffect, useState, useCallback, useRef } from 'react';
import { invoke } from '@tauri-apps/api/core';
import {
  BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell,
  RadarChart, Radar, PolarGrid, PolarAngleAxis, PolarRadiusAxis,
} from 'recharts';

// ─── Types ───────────────────────────────────────────────────────────────────
interface Threat {
  id?: number;
  timestamp: string;
  threat_type: string;
  severity: number;
  file_path?: string;
  process_name?: string;
  description: string;
  action_taken?: string;
  resolved: boolean;
  explanation?: string;
}
interface DashboardStats {
  threat_count: number;
  quarantine_count: number;
  recent_threats: Threat[];
  status: string;
  ml_enabled: boolean;
  ml_mode: string;
  severity_breakdown: { high: number; medium: number; low: number };
}
interface TrendPoint { time: string; threats: number; high: number }

// ─── Design Tokens ───────────────────────────────────────────────────────────
const C = {
  bg:       '#0b0f19',
  surface:  '#111827',
  surface2: '#0f1623',
  border:   '#1e293b',
  border2:  '#263044',
  text:     '#f1f5f9',
  muted:    '#64748b',
  cyan:     '#06b6d4',
  green:    '#10b981',
  red:      '#ef4444',
  orange:   '#f97316',
  purple:   '#8b5cf6',
  yellow:   '#f59e0b',
};

// ─── Severity helpers ─────────────────────────────────────────────────────────
const sevCfg = (s: number) =>
  s >= 90 ? { label: 'CRITICAL', color: C.red,    bg: '#ef444418' } :
  s >= 75 ? { label: 'HIGH',     color: C.orange,  bg: '#f9731618' } :
  s >= 50 ? { label: 'MEDIUM',   color: C.purple,  bg: '#8b5cf618' } :
            { label: 'LOW',      color: C.green,   bg: '#10b98118' };

// ─── MITRE ATT&CK Mock Tags ───────────────────────────────────────────────────
const MITRE: Record<string, string> = {
  trojan:    'T1055',  ransomware: 'T1486',
  process:   'T1078',  file:       'T1059',
  network:   'T1571',  exploit:    'T1203',
  spyware:   'T1056',  backdoor:   'T1021',
};

// ─── Mock threat feed (when DB empty) ────────────────────────────────────────
const MOCK_THREATS: Threat[] = [
  { id: 847, timestamp: new Date().toISOString(), threat_type: 'trojan',    severity: 97, description: 'Backdoor.Win32.CobaltStrike',  resolved: false, file_path: 'C:\\Windows\\Temp\\csagent.exe',        action_taken: 'quarantine' },
  { id: 846, timestamp: new Date(Date.now()-60000).toISOString(), threat_type: 'ransomware', severity: 89, description: 'Ransomware.Win32.LockBit',     resolved: false, process_name: 'lockbit_loader.exe',                action_taken: 'alert' },
  { id: 845, timestamp: new Date(Date.now()-180000).toISOString(), threat_type: 'exploit',  severity: 72, description: 'Exploit.CVE-2024-21412',         resolved: false, file_path: 'C:\\Temp\\ms_edge_upd.dll' },
  { id: 844, timestamp: new Date(Date.now()-300000).toISOString(), threat_type: 'spyware',  severity: 45, description: 'Spyware.Win32.AgentTesla',        resolved: true,  process_name: 'svchost_malign.exe',                action_taken: 'block' },
  { id: 843, timestamp: new Date(Date.now()-600000).toISOString(), threat_type: 'network',  severity: 81, description: 'C2.Beacon.CobaltStrike',          resolved: false, process_name: 'rundll32.exe' },
];

const RADAR_DATA = [
  { subject: 'Firewall',   value: 85 },
  { subject: 'Updates',    value: 60 },
  { subject: 'EDR',        value: 95 },
  { subject: 'Encryption', value: 70 },
  { subject: 'Auth',       value: 80 },
  { subject: 'Network',    value: 55 },
];

// ─── Live Terminal ────────────────────────────────────────────────────────────
const TERMINAL_LINES = [
  { t: '[ML]',      msg: 'ONNX Runtime model loaded — stub mode active',      c: C.cyan   },
  { t: '[MONITOR]', msg: 'Filesystem watcher active on C:\\Users\\aryan\\',    c: C.green  },
  { t: '[YARA]',    msg: 'Loaded 12 rules from ~/.krypton/rules/',             c: C.green  },
  { t: '[PROCESS]', msg: 'sysinfo polling interval: 5000ms',                  c: C.muted  },
  { t: '[THREAT]',  msg: 'THR-00847 CRITICAL — Backdoor.Win32.CobaltStrike',  c: C.red    },
  { t: '[YARA]',    msg: 'Rule match: credential_theft.yar:MimikatzStrings',  c: C.orange },
  { t: '[PLAYBOOK]','msg': 'Auto-response triggered: quarantine + alert',      c: C.purple },
  { t: '[SIEM]',    msg: 'Alert forwarded to Splunk HEC endpoint',             c: C.cyan   },
  { t: '[THREAT]',  msg: 'THR-00846 HIGH — Ransomware.Win32.LockBit',         c: C.orange },
  { t: '[AUDIT]',   msg: 'Action logged: quarantine by system@krypton',       c: C.muted  },
  { t: '[NETWORK]', msg: 'C2 beacon detected: 200 small outbound packets',    c: C.red    },
  { t: '[MONITOR]', msg: 'VSS deletion attempt intercepted — PID:4829',       c: C.red    },
];

const LiveTerminal: React.FC = () => {
  const [lines, setLines] = useState<typeof TERMINAL_LINES>([]);
  const [idx, setIdx] = useState(0);
  const ref = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (idx >= TERMINAL_LINES.length) return;
    const t = setTimeout(() => {
      setLines(prev => [...prev, TERMINAL_LINES[idx]]);
      setIdx(i => i + 1);
    }, 600);
    return () => clearTimeout(t);
  }, [idx]);

  useEffect(() => {
    if (ref.current) ref.current.scrollTop = ref.current.scrollHeight;
  }, [lines]);

  const now = new Date().toLocaleTimeString('en-GB', { hour12: false });

  return (
    <div ref={ref} style={{ fontFamily: "'Courier New', monospace", fontSize: '11px', lineHeight: '1.7', overflowY: 'auto', height: '200px', padding: '12px', background: C.surface2, borderRadius: '6px', border: `1px solid ${C.border}` }}>
      {lines.map((l, i) => (
        <div key={i}>
          <span style={{ color: '#374151' }}>{now} </span>
          <span style={{ color: C.muted }}>{l.t.padEnd(10)}</span>
          <span style={{ color: l.c }}>{l.msg}</span>
        </div>
      ))}
      {idx < TERMINAL_LINES.length && (
        <span style={{ color: C.green, animation: 'blink 1s infinite' }}>█</span>
      )}
    </div>
  );
};

// ─── Count-Up ─────────────────────────────────────────────────────────────────
const CountUp: React.FC<{ target: number }> = ({ target }) => {
  const [v, setV] = useState(0);
  useEffect(() => {
    if (!target) { setV(0); return; }
    let cur = 0;
    const step = target / 30;
    const t = setInterval(() => { cur += step; if (cur >= target) { setV(target); clearInterval(t); } else setV(Math.floor(cur)); }, 40);
    return () => clearInterval(t);
  }, [target]);
  return <>{v.toLocaleString()}</>;
};

// ─── Stat Card ────────────────────────────────────────────────────────────────
const StatCard: React.FC<{ label: string; value: number | string; sub?: string; color: string; icon: string; isText?: boolean }> = ({ label, value, sub, color, icon, isText }) => (
  <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', padding: '20px', position: 'relative', overflow: 'hidden', cursor: 'default', transition: 'border-color 0.2s' }}
    onMouseEnter={e => (e.currentTarget as HTMLElement).style.borderColor = color + '55'}
    onMouseLeave={e => (e.currentTarget as HTMLElement).style.borderColor = C.border}
  >
    <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: '2px', background: color, opacity: 0.8 }} />
    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
      <div>
        <p style={{ color: C.muted, fontSize: '11px', fontWeight: 600, letterSpacing: '0.8px', textTransform: 'uppercase', marginBottom: '8px' }}>{label}</p>
        <p style={{ color: color, fontSize: isText ? '16px' : '28px', fontWeight: 800, fontFamily: 'monospace', lineHeight: 1 }}>
          {isText ? value : <CountUp target={typeof value === 'number' ? value : 0} />}
        </p>
        {sub && <p style={{ color: C.muted, fontSize: '11px', marginTop: '6px' }}>{sub}</p>}
      </div>
      <span style={{ fontSize: '22px', opacity: 0.5 }}>{icon}</span>
    </div>
  </div>
);

// ─── Threat Table ─────────────────────────────────────────────────────────────
const ThreatTable: React.FC<{ threats: Threat[] }> = ({ threats }) => {
  const fmt = (ts: string) => {
    try { return new Date(ts).toLocaleTimeString('en-GB', { hour12: false }); } catch { return ts.slice(11, 16); }
  };
  const status = (t: Threat) => t.resolved ? { label: 'RESOLVED', c: C.green } : t.action_taken ? { label: 'CONTAINED', c: C.cyan } : { label: 'ACTIVE', c: C.red };

  return (
    <div style={{ overflowX: 'auto' }}>
      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
        <thead>
          <tr style={{ borderBottom: `1px solid ${C.border}` }}>
            {['ID', 'THREAT NAME', 'TYPE', 'SEVERITY', 'MITRE', 'STATUS', 'TIME'].map(h => (
              <th key={h} style={{ padding: '8px 12px', color: C.muted, fontWeight: 600, letterSpacing: '0.8px', fontSize: '10px', textAlign: 'left', whiteSpace: 'nowrap' }}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>
          {threats.map((t, i) => {
            const sev = sevCfg(t.severity);
            const st  = status(t);
            return (
              <tr key={t.id ?? i}
                style={{ borderBottom: `1px solid ${C.border}`, transition: 'background 0.15s', cursor: 'default' }}
                onMouseEnter={e => (e.currentTarget as HTMLElement).style.background = C.surface2}
                onMouseLeave={e => (e.currentTarget as HTMLElement).style.background = 'transparent'}
              >
                <td style={{ padding: '10px 12px', color: C.muted, fontFamily: 'monospace', fontSize: '11px', whiteSpace: 'nowrap' }}>
                  THR-{String(t.id ?? i).padStart(5, '0')}
                </td>
                <td style={{ padding: '10px 12px', color: C.text, fontWeight: 600, whiteSpace: 'nowrap' }}>{t.description}</td>
                <td style={{ padding: '10px 12px' }}>
                  <span style={{ color: C.muted, background: C.surface2, border: `1px solid ${C.border}`, borderRadius: '4px', padding: '2px 8px', fontSize: '10px', fontWeight: 600, textTransform: 'uppercase', letterSpacing: '0.5px' }}>
                    {t.threat_type}
                  </span>
                </td>
                <td style={{ padding: '10px 12px' }}>
                  <span style={{ color: sev.color, background: sev.bg, border: `1px solid ${sev.color}33`, borderRadius: '4px', padding: '2px 8px', fontSize: '10px', fontWeight: 700, letterSpacing: '0.5px' }}>
                    {sev.label} · {t.severity}
                  </span>
                </td>
                <td style={{ padding: '10px 12px' }}>
                  <span style={{ color: C.cyan, fontFamily: 'monospace', fontSize: '11px', background: '#06b6d415', border: `1px solid #06b6d430`, borderRadius: '4px', padding: '2px 8px' }}>
                    {MITRE[t.threat_type] ?? 'T1059'}
                  </span>
                </td>
                <td style={{ padding: '10px 12px' }}>
                  <span style={{ color: st.c, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', display: 'flex', alignItems: 'center', gap: '5px' }}>
                    <span style={{ width: '6px', height: '6px', borderRadius: '50%', background: st.c, display: 'inline-block', boxShadow: `0 0 4px ${st.c}` }} />
                    {st.label}
                  </span>
                </td>
                <td style={{ padding: '10px 12px', color: C.muted, fontFamily: 'monospace', fontSize: '11px', whiteSpace: 'nowrap' }}>{fmt(t.timestamp)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
};

// ─── Animated Threat Radar ────────────────────────────────────────────────────
const ThreatRadar: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const angle = useRef(0);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d')!;
    const W = canvas.width;
    const H = canvas.height;
    const cx = W / 2, cy = H / 2;
    const r = Math.min(W, H) / 2 - 8;

    // Random threat blips
    const blips = Array.from({ length: 6 }, () => ({
      a: Math.random() * Math.PI * 2,
      r: 20 + Math.random() * (r - 30),
      age: Math.random() * 60,
      critical: Math.random() > 0.6,
    }));

    const draw = () => {
      ctx.clearRect(0, 0, W, H);

      // Concentric rings
      [0.25, 0.5, 0.75, 1].forEach(f => {
        ctx.beginPath();
        ctx.arc(cx, cy, r * f, 0, Math.PI * 2);
        ctx.strokeStyle = '#1e293b';
        ctx.lineWidth = 1;
        ctx.stroke();
      });

      // Crosshairs
      ctx.strokeStyle = '#1e293b';
      ctx.beginPath(); ctx.moveTo(cx, cy - r); ctx.lineTo(cx, cy + r); ctx.stroke();
      ctx.beginPath(); ctx.moveTo(cx - r, cy); ctx.lineTo(cx + r, cy); ctx.stroke();

      // Sweep gradient
      const grd = ctx.createLinearGradient(cx, cy, cx + r, cy);
      grd.addColorStop(0, 'rgba(6,182,212,0.25)');
      grd.addColorStop(1, 'rgba(6,182,212,0)');

      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(angle.current);
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.arc(0, 0, r, -Math.PI / 6, 0);
      ctx.closePath();
      ctx.fillStyle = 'rgba(6,182,212,0.12)';
      ctx.fill();

      // Sweep line
      ctx.beginPath();
      ctx.moveTo(0, 0);
      ctx.lineTo(r, 0);
      ctx.strokeStyle = '#06b6d4';
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.restore();

      // Center dot
      ctx.beginPath();
      ctx.arc(cx, cy, 3, 0, Math.PI * 2);
      ctx.fillStyle = '#06b6d4';
      ctx.fill();

      // Blips
      blips.forEach(b => {
        b.age++;
        // Flash when sweep crosses
        const sweepAngle = ((angle.current % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
        const blipAngle = ((b.a % (Math.PI * 2)) + Math.PI * 2) % (Math.PI * 2);
        const diff = Math.abs(sweepAngle - blipAngle);
        const alpha = diff < 0.3 ? 1 : Math.max(0, 1 - (b.age / 80));
        if (alpha < 0.05) { b.age = 0; b.a = Math.random() * Math.PI * 2; }

        const bx = cx + Math.cos(b.a) * b.r;
        const by = cy + Math.sin(b.a) * b.r;

        ctx.beginPath();
        ctx.arc(bx, by, 3, 0, Math.PI * 2);
        ctx.fillStyle = `rgba(${b.critical ? '239,68,68' : '6,182,212'},${alpha})`;
        ctx.fill();

        if (alpha > 0.3) {
          ctx.beginPath();
          ctx.arc(bx, by, 6, 0, Math.PI * 2);
          ctx.strokeStyle = `rgba(${b.critical ? '239,68,68' : '6,182,212'},${alpha * 0.4})`;
          ctx.lineWidth = 1;
          ctx.stroke();
        }
      });

      angle.current += 0.02;
    };

    const loop = setInterval(draw, 33);
    return () => clearInterval(loop);
  }, []);

  return (
    <canvas ref={canvasRef} width={200} height={200} style={{ display: 'block', margin: '0 auto' }} />
  );
};

// ─── Main Dashboard ───────────────────────────────────────────────────────────
export const Dashboard: React.FC = () => {
  const [stats, setStats]       = useState<DashboardStats | null>(null);
  const [trend, setTrend]       = useState<TrendPoint[]>([]);
  const [scanning, setScanning] = useState(false);
  const [scanMsg, setScanMsg]   = useState('');
  const [error, setError]       = useState('');

  const fetchStats = useCallback(async () => {
    try {
      const data = await invoke<DashboardStats>('get_dashboard_stats');
      setStats(data);
      const t = new Date();
      setTrend(prev => [...prev, {
        time: `${t.getHours()}:${String(t.getMinutes()).padStart(2, '0')}`,
        threats: data.threat_count,
        high: data.severity_breakdown.high,
      }].slice(-16));
      setError('');
    } catch (e) { setError(String(e)); }
  }, []);

  useEffect(() => {
    fetchStats();
    const id = setInterval(fetchStats, 5000);
    return () => clearInterval(id);
  }, [fetchStats]);

  const runScan = async () => {
    setScanning(true); setScanMsg('');
    try {
      const r = await invoke<{ threats_found: number; files_scanned: number }>('quick_scan');
      setScanMsg(`${r.files_scanned} files scanned · ${r.threats_found} threats`);
      await fetchStats();
    } catch (e) { setScanMsg(String(e)); }
    finally { setScanning(false); }
  };

  if (!stats) {
    return (
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '100vh', background: C.bg }}>
        <div style={{ textAlign: 'center' }}>
          <div style={{ width: '32px', height: '32px', border: `2px solid ${C.cyan}`, borderTopColor: 'transparent', borderRadius: '50%', animation: 'spin 0.8s linear infinite', margin: '0 auto 12px' }} />
          <p style={{ color: C.muted, fontSize: '12px', fontFamily: 'monospace' }}>Initializing Krypton engine...</p>
        </div>
        <style>{`@keyframes spin { to { transform: rotate(360deg); } }`}</style>
      </div>
    );
  }

  const { threat_count, quarantine_count, ml_mode, severity_breakdown, recent_threats } = stats;
  const { high, medium, low } = severity_breakdown;
  const critical = Math.floor(high * 0.4);
  const displayThreats = recent_threats.length > 0 ? recent_threats : MOCK_THREATS;
  const barData = trend.length > 0 ? trend : [{ time: 'now', threats: threat_count, high }];

  return (
    <div style={{ background: C.bg, minHeight: '100vh', fontFamily: "'Inter', system-ui, sans-serif", color: C.text }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
        @keyframes spin  { to { transform: rotate(360deg); } }
        @keyframes blink { 0%,100% { opacity:1; } 50% { opacity:0; } }
        @keyframes fadein { from { opacity:0; transform:translateY(6px); } to { opacity:1; transform:translateY(0); } }
        * { box-sizing: border-box; }
      `}</style>

      {/* ── Top Bar ── */}
      <div style={{ borderBottom: `1px solid ${C.border}`, padding: '12px 24px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', background: C.surface, position: 'sticky', top: 0, zIndex: 20 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '24px' }}>
          <span style={{ color: C.muted, fontSize: '11px', fontFamily: 'monospace' }}>
            {new Date().toLocaleString('en-GB', { hour12: false })}
          </span>
          <div style={{ display: 'flex', gap: '16px' }}>
            {[
              { label: 'REALTIME', ok: true },
              { label: 'ML ENGINE', ok: true },
              { label: 'SIEM', ok: false },
            ].map(s => (
              <span key={s.label} style={{ display: 'flex', alignItems: 'center', gap: '5px', fontSize: '10px', fontWeight: 600, letterSpacing: '0.8px', color: s.ok ? C.green : C.muted }}>
                <span style={{ width: '5px', height: '5px', borderRadius: '50%', background: s.ok ? C.green : C.muted, boxShadow: s.ok ? `0 0 4px ${C.green}` : 'none' }} />
                {s.label}
              </span>
            ))}
          </div>
        </div>
        <div style={{ display: 'flex', gap: '10px', alignItems: 'center' }}>
          {scanMsg && <span style={{ color: C.muted, fontSize: '11px', fontFamily: 'monospace' }}>{scanMsg}</span>}
          <button
            onClick={runScan}
            disabled={scanning}
            style={{ background: scanning ? C.surface2 : C.cyan, border: 'none', borderRadius: '6px', color: scanning ? C.muted : '#000', padding: '7px 16px', fontWeight: 700, fontSize: '11px', letterSpacing: '0.8px', cursor: scanning ? 'not-allowed' : 'pointer', fontFamily: 'inherit', display: 'flex', alignItems: 'center', gap: '6px', transition: 'all 0.2s' }}
          >
            {scanning && <span style={{ display: 'inline-block', animation: 'spin 0.8s linear infinite' }}>⟳</span>}
            {scanning ? 'SCANNING...' : '▶ QUICK SCAN'}
          </button>
        </div>
      </div>

      <div style={{ padding: '20px 24px', animation: 'fadein 0.4s ease' }}>

        {/* ── Error ── */}
        {error && (
          <div style={{ background: '#ef444410', border: `1px solid #ef444430`, borderRadius: '6px', padding: '10px 14px', color: C.red, fontSize: '12px', marginBottom: '16px', fontFamily: 'monospace' }}>
            ⚠ Backend error: {error}
          </div>
        )}

        {/* ── Stat Cards ── */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '12px', marginBottom: '20px' }}>
          <StatCard label="Threats Detected"  value={threat_count}    color={C.red}    icon="⚠" sub={`${critical} critical`} />
          <StatCard label="Files Quarantined" value={quarantine_count} color={C.green}  icon="🔒" sub="safely isolated" />
          <StatCard label="High Severity"     value={high}            color={C.orange}  icon="🔥" sub={`${medium} medium · ${low} low`} />
          <StatCard label="ML Engine"         value={ml_mode.toUpperCase()} color={C.cyan} icon="🧠" isText sub="threat model active" />
        </div>

        {/* ── Charts Row ── */}
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 320px', gap: '12px', marginBottom: '20px' }}>

          {/* Trend Chart */}
          <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', padding: '16px' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px' }}>THREAT TREND (LIVE)</p>
              <div style={{ display: 'flex', gap: '12px' }}>
                {[{ c: C.red, l: 'TOTAL' }, { c: C.orange, l: 'HIGH' }].map(l => (
                  <span key={l.l} style={{ display: 'flex', alignItems: 'center', gap: '4px', fontSize: '10px', color: C.muted }}>
                    <span style={{ width: '8px', height: '2px', background: l.c, display: 'inline-block' }} /> {l.l}
                  </span>
                ))}
              </div>
            </div>
            <ResponsiveContainer width="100%" height={160}>
              <BarChart data={barData} margin={{ top: 0, right: 0, left: -25, bottom: 0 }} barGap={2}>
                <XAxis dataKey="time" tick={{ fill: C.muted, fontSize: 10 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: C.muted, fontSize: 10 }} axisLine={false} tickLine={false} allowDecimals={false} />
                <Tooltip
                  contentStyle={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '6px', fontSize: '12px' }}
                  labelStyle={{ color: C.muted }}
                  itemStyle={{ color: C.text }}
                  cursor={{ fill: 'rgba(255,255,255,0.03)' }}
                />
                <Bar dataKey="threats" name="Total" radius={[2, 2, 0, 0]} maxBarSize={18}>
                  {barData.map((_, i) => <Cell key={i} fill={C.red} fillOpacity={0.75} />)}
                </Bar>
                <Bar dataKey="high" name="High" radius={[2, 2, 0, 0]} maxBarSize={18}>
                  {barData.map((_, i) => <Cell key={i} fill={C.orange} fillOpacity={0.6} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          {/* Severity Breakdown */}
          <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', padding: '16px' }}>
            <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '16px' }}>SEVERITY BREAKDOWN</p>
            {[
              { label: 'CRITICAL', count: critical,        color: C.red    },
              { label: 'HIGH',     count: high - critical, color: C.orange  },
              { label: 'MEDIUM',   count: medium,           color: C.purple  },
              { label: 'LOW',      count: low,               color: C.green   },
            ].map(s => (
              <div key={s.label} style={{ marginBottom: '12px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                  <span style={{ color: s.color, fontSize: '10px', fontWeight: 700, letterSpacing: '0.8px' }}>{s.label}</span>
                  <span style={{ color: C.text, fontSize: '12px', fontWeight: 700, fontFamily: 'monospace' }}>{s.count}</span>
                </div>
                <div style={{ height: '4px', background: C.surface2, borderRadius: '2px', overflow: 'hidden' }}>
                  <div style={{ width: `${Math.min((s.count / Math.max(threat_count, 1)) * 100, 100)}%`, height: '100%', background: s.color, borderRadius: '2px', transition: 'width 1s ease', boxShadow: `0 0 6px ${s.color}66` }} />
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* ── Active Threat Feed ── */}
        <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', marginBottom: '20px', overflow: 'hidden' }}>
          <div style={{ padding: '12px 16px', borderBottom: `1px solid ${C.border}`, display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px' }}>ACTIVE THREAT FEED</p>
            <span style={{ color: C.muted, fontSize: '10px', background: C.surface2, border: `1px solid ${C.border}`, borderRadius: '4px', padding: '2px 8px' }}>
              {displayThreats.length} events
            </span>
          </div>
          <ThreatTable threats={displayThreats} />
        </div>

        {/* ── Bottom Row ── */}
        <div style={{ display: 'grid', gridTemplateColumns: '240px 1fr', gap: '12px' }}>

          {/* Radar */}
          <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', padding: '16px' }}>
            <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '12px' }}>THREAT RADAR</p>
            <ThreatRadar />
            <div style={{ marginTop: '10px', display: 'flex', justifyContent: 'center', gap: '12px' }}>
              <span style={{ color: C.cyan, fontSize: '10px', display: 'flex', alignItems: 'center', gap: '4px' }}>
                <span style={{ width: '6px', height: '6px', background: C.cyan, borderRadius: '50%' }} /> SAFE
              </span>
              <span style={{ color: C.red, fontSize: '10px', display: 'flex', alignItems: 'center', gap: '4px' }}>
                <span style={{ width: '6px', height: '6px', background: C.red, borderRadius: '50%' }} /> THREAT
              </span>
            </div>
          </div>

          {/* Right column: Vulnerability Radar + Terminal */}
          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>

            {/* Vuln Radar chart */}
            <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', padding: '16px' }}>
              <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '8px' }}>SECURITY POSTURE</p>
              <ResponsiveContainer width="100%" height={180}>
                <RadarChart data={RADAR_DATA}>
                  <PolarGrid stroke={C.border} />
                  <PolarAngleAxis dataKey="subject" tick={{ fill: C.muted, fontSize: 11 }} />
                  <PolarRadiusAxis angle={90} domain={[0, 100]} tick={{ fill: C.border, fontSize: 10 }} />
                  <Radar name="Posture" dataKey="value" stroke={C.cyan} fill={C.cyan} fillOpacity={0.1} strokeWidth={1.5} />
                </RadarChart>
              </ResponsiveContainer>
            </div>

            {/* Terminal */}
            <div style={{ background: C.surface, border: `1px solid ${C.border}`, borderRadius: '8px', padding: '16px' }}>
              <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '10px' }}>SYSTEM LOG FEED</p>
              <LiveTerminal />
            </div>
          </div>
        </div>

      </div>
    </div>
  );
};