import { useState } from 'react';
import { Dashboard } from './components/Dashboard';
import { Settings } from './components/Settings';
import { Hardening } from './components/Hardening';
import { ThreatHunting } from './components/ThreatHunting';
import './index.css';

type Tab = 'dashboard' | 'hunting' | 'settings' | 'hardening';

const C = {
  bg:      '#0b0f19',
  surface: '#111827',
  border:  '#1e293b',
  text:    '#f1f5f9',
  muted:   '#64748b',
  cyan:    '#06b6d4',
  green:   '#10b981',
};

const NAV: { id: Tab; label: string; icon: string }[] = [
  { id: 'dashboard', label: 'Dashboard',      icon: '▦' },
  { id: 'hunting',   label: 'Threat Hunting', icon: '⌕' },
  { id: 'settings',  label: 'Settings',       icon: '⚙' },
  { id: 'hardening', label: 'Hardening',      icon: '◈' },
];

function App() {
  const [tab, setTab] = useState<Tab>('dashboard');

  return (
    <div style={{ display: 'flex', height: '100vh', overflow: 'hidden', background: C.bg, fontFamily: "'Inter', system-ui, sans-serif", color: C.text }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap');
        * { box-sizing: border-box; margin: 0; padding: 0; }
        ::-webkit-scrollbar { width: 4px; }
        ::-webkit-scrollbar-track { background: #0b0f19; }
        ::-webkit-scrollbar-thumb { background: #1e293b; border-radius: 2px; }
        ::-webkit-scrollbar-thumb:hover { background: #263044; }
        ::selection { background: #06b6d430; color: #fff; }
        @keyframes pulse { 0%,100% { opacity:1; } 50% { opacity:0.5; } }
        .nav-item { display: flex; align-items: center; gap: 10px; padding: 9px 12px; border-radius: 6px; cursor: pointer; font-size: 13px; font-weight: 500; color: #64748b; border: 1px solid transparent; transition: all 0.15s; background: transparent; width: 100%; font-family: inherit; text-align: left; }
        .nav-item:hover { background: #1e293b33; color: #94a3b8; }
        .nav-item.active { background: #06b6d415; border-color: #06b6d430; color: #06b6d4; font-weight: 600; }
      `}</style>

      {/* ── Sidebar ── */}
      <aside style={{ width: '216px', flexShrink: 0, height: '100vh', display: 'flex', flexDirection: 'column', background: C.surface, borderRight: `1px solid ${C.border}`, zIndex: 10 }}>

        {/* Logo */}
        <div style={{ padding: '18px 16px', borderBottom: `1px solid ${C.border}` }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
            <div style={{ width: '32px', height: '32px', background: '#06b6d415', border: `1px solid #06b6d430`, borderRadius: '6px', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '16px', color: C.cyan }}>⬡</div>
            <div>
              <div style={{ color: C.text, fontSize: '15px', fontWeight: 800, letterSpacing: '-0.3px', lineHeight: 1 }}>KRYPTON</div>
              <div style={{ color: C.muted, fontSize: '9px', letterSpacing: '2px', fontWeight: 600, marginTop: '2px' }}>EDR PLATFORM</div>
            </div>
          </div>
        </div>

        {/* Version badge */}
        <div style={{ padding: '8px 16px', borderBottom: `1px solid ${C.border}` }}>
          <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
            <span style={{ background: '#06b6d415', color: C.cyan, fontSize: '9px', fontWeight: 700, letterSpacing: '0.8px', padding: '2px 7px', borderRadius: '3px', border: `1px solid #06b6d430` }}>v0.1.0</span>
            <span style={{ background: '#8b5cf615', color: '#8b5cf6', fontSize: '9px', fontWeight: 700, letterSpacing: '0.8px', padding: '2px 7px', borderRadius: '3px', border: `1px solid #8b5cf630` }}>PHASE 5</span>
          </div>
        </div>

        {/* Nav */}
        <nav style={{ flex: 1, padding: '10px 8px', display: 'flex', flexDirection: 'column', gap: '2px', overflowY: 'auto' }}>
          <p style={{ color: C.muted, fontSize: '9px', fontWeight: 700, letterSpacing: '1.5px', padding: '4px 8px 6px', marginTop: '4px' }}>NAVIGATION</p>
          {NAV.map(n => (
            <button key={n.id} className={`nav-item ${tab === n.id ? 'active' : ''}`} onClick={() => setTab(n.id)}>
              <span style={{ fontSize: '15px', opacity: tab === n.id ? 1 : 0.5, width: '18px', textAlign: 'center' }}>{n.icon}</span>
              {n.label}
            </button>
          ))}
        </nav>

        {/* Status */}
        <div style={{ margin: '8px', padding: '12px', background: '#10b98110', border: `1px solid #10b98120`, borderRadius: '6px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '7px', marginBottom: '4px' }}>
            <span style={{ width: '6px', height: '6px', background: C.green, borderRadius: '50%', boxShadow: `0 0 5px ${C.green}`, animation: 'pulse 2s infinite' }} />
            <span style={{ color: C.green, fontSize: '10px', fontWeight: 700, letterSpacing: '1px' }}>PROTECTION ACTIVE</span>
          </div>
          <p style={{ color: C.muted, fontSize: '10px', paddingLeft: '13px' }}>All monitors running</p>
        </div>

        {/* Footer */}
        <div style={{ padding: '10px 16px', borderTop: `1px solid ${C.border}` }}>
          <p style={{ color: '#374151', fontSize: '9px', fontFamily: 'monospace' }}>Rust + Tauri 2 · Windows x64</p>
        </div>
      </aside>

      {/* ── Main ── */}
      <main style={{ flex: 1, overflowY: 'auto' }}>
        {tab === 'dashboard' && <Dashboard />}
        {tab === 'hunting'   && <ThreatHunting />}
        {tab === 'settings'  && <Settings />}
        {tab === 'hardening' && <Hardening />}
      </main>
    </div>
  );
}

export default App;
