import React, { useState, useEffect, useCallback } from 'react';
import { invoke } from '@tauri-apps/api/core';

interface AppConfig {
  cloud_enabled: boolean;
  enterprise_mode: boolean;
  detection_sensitivity: number;
  scan_frequency: number;
}
interface WhitelistEntry { id: number; entity: string; entity_type: string; }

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
};

export const Settings: React.FC = () => {
  const [cloudEnabled, setCloudEnabled] = useState(false);
  const [enterpriseMode, setEnterpriseMode] = useState(false);
  const [sensitivity, setSensitivity] = useState(75);
  const [whitelist, setWhitelist] = useState<WhitelistEntry[]>([]);
  const [newEntity, setNewEntity] = useState('');
  const [newEntityType, setNewEntityType] = useState('File');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [siemUrl, setSiemUrl] = useState('');
  const [siemToken, setSiemToken] = useState('');

  useEffect(() => {
    invoke<AppConfig>('load_config').then(cfg => {
      setCloudEnabled(cfg.cloud_enabled);
      setEnterpriseMode(cfg.enterprise_mode);
      setSensitivity(Math.round(cfg.detection_sensitivity * 100));
    }).catch(e => setError(String(e)));
  }, []);

  const persistConfig = useCallback((cloud: boolean, enterprise: boolean, sens: number) => {
    invoke('save_config', {
      cloudEnabled: cloud, enterpriseMode: enterprise,
      detectionSensitivity: Math.max(0, Math.min(1, sens / 100)), scanFrequency: 60,
    }).catch(e => setError(String(e)));
  }, []);

  const toast = (msg: string) => { setSuccess(msg); setTimeout(() => setSuccess(null), 3000); };

  const handleCloudToggle = () => { const n = !cloudEnabled; setCloudEnabled(n); persistConfig(n, enterpriseMode, sensitivity); toast(`Cloud Sync ${n ? 'enabled' : 'disabled'}`); };
  const handleEnterpriseToggle = () => { const n = !enterpriseMode; setEnterpriseMode(n); persistConfig(cloudEnabled, n, sensitivity); toast(`Enterprise Mode ${n ? 'enabled' : 'disabled'}`); };
  const handleSensitivity = (v: number) => { setSensitivity(v); persistConfig(cloudEnabled, enterpriseMode, v); };

  const fetchWhitelist = useCallback(() => {
    invoke<WhitelistEntry[]>('get_whitelist').then(setWhitelist).catch(e => setError(String(e)));
  }, []);
  useEffect(() => { fetchWhitelist(); }, [fetchWhitelist]);

  const handleAddWhitelist = async () => {
    if (!newEntity.trim()) return;
    setLoading(true); setError(null);
    try {
      await invoke('add_whitelist', { entity: newEntity.trim(), entityType: newEntityType.toLowerCase() });
      toast(`Added "${newEntity}" to whitelist`); setNewEntity(''); fetchWhitelist();
    } catch (e: any) { setError(e.toString()); }
    finally { setLoading(false); }
  };

  const handleRemoveWhitelist = async (id: number) => {
    try { await invoke('remove_whitelist', { id }); toast('Removed from whitelist'); fetchWhitelist(); }
    catch (e: any) { setError(e.toString()); }
  };

  const handleSiemSave = async () => {
    try {
      await invoke('update_siem_config', { url: siemUrl || null, token: siemToken || null });
      toast('SIEM configuration saved');
    } catch (e: any) { setError(e.toString()); }
  };

  const sensLabel = sensitivity < 40 ? 'PERMISSIVE' : sensitivity < 70 ? 'BALANCED' : 'AGGRESSIVE';
  const sensColor = sensitivity < 40 ? C.green : sensitivity < 70 ? C.orange : C.red;

  return (
    <div style={{ background: C.bg, minHeight: '100vh', fontFamily: "'Inter', system-ui, sans-serif", padding: '24px', color: C.text }}>
      <style>{`
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&display=swap');
        @keyframes fade-in { from { opacity:0; transform:translateY(-4px); } to { opacity:1; transform:translateY(0); } }
        .settings-card { background: ${C.surface}; border: 1px solid ${C.border}; border-radius: 8px; padding: 24px; margin-bottom: 20px; }
        .toggle-track { width: 44px; height: 24px; border-radius: 12px; cursor: pointer; transition: all 0.3s; position: relative; border: 1px solid ${C.border}; }
        .toggle-thumb { width: 18px; height: 18px; border-radius: 9px; background: #fff; position: absolute; top: 2px; transition: all 0.3s; }
        .settings-input { background: ${C.surface2}; border: 1px solid ${C.border}; border-radius: 6px; color: ${C.text}; padding: 10px 14px; font-size: 13px; font-family: inherit; outline: none; transition: border-color 0.2s; width: 100%; box-sizing: border-box; }
        .settings-input:focus { border-color: ${C.cyan}88; }
        .settings-input::placeholder { color: ${C.muted}88; }
      `}</style>

      <div style={{ maxWidth: '860px', margin: '0 auto' }}>

        {/* Header */}
        <div style={{ marginBottom: '24px', paddingBottom: '16px', borderBottom: `1px solid ${C.border}` }}>
          <h1 style={{ fontSize: '18px', fontWeight: 800, color: C.text, marginBottom: '4px' }}>Protection Settings</h1>
          <p style={{ color: C.muted, fontSize: '12px' }}>Configure detection engines, integrations, and access control</p>
        </div>

        {/* Toast */}
        {(error || success) && (
          <div style={{
            background: error ? '#ef444415' : '#10b98115',
            border: `1px solid ${error ? '#ef444430' : '#10b98130'}`,
            borderRadius: '8px', padding: '12px 16px',
            color: error ? C.red : C.green,
            fontSize: '12px', marginBottom: '16px', animation: 'fade-in 0.3s ease',
            fontFamily: 'monospace'
          }}>
            {error ?? success}
          </div>
        )}

        {/* Engine Config */}
        <div className="settings-card">
          <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '20px' }}>ENGINE CONFIGURATION</p>

          {/* Cloud Toggle */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px', paddingBottom: '20px', borderBottom: `1px solid ${C.border}` }}>
            <div style={{ display: 'flex', gap: '14px', alignItems: 'center' }}>
              <div style={{ width: '40px', height: '40px', background: '#3b82f615', border: '1px solid #3b82f630', borderRadius: '8px', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '18px', color: '#3b82f6' }}>☁</div>
              <div>
                <p style={{ color: C.text, fontWeight: 700, fontSize: '13px', margin: '0 0 2px' }}>Cloud Intelligence Sync</p>
                <p style={{ color: C.muted, fontSize: '12px', margin: 0 }}>Community-driven threat intelligence updates</p>
              </div>
            </div>
            <div
              className="toggle-track"
              style={{ background: cloudEnabled ? `${C.cyan}22` : C.surface2, borderColor: cloudEnabled ? `${C.cyan}66` : C.border }}
              onClick={handleCloudToggle}
            >
              <div className="toggle-thumb" style={{ left: cloudEnabled ? '22px' : '2px', background: cloudEnabled ? C.cyan : C.muted }} />
            </div>
          </div>

          {/* Enterprise Toggle */}
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px', paddingBottom: '20px', borderBottom: `1px solid ${C.border}` }}>
            <div style={{ display: 'flex', gap: '14px', alignItems: 'center' }}>
              <div style={{ width: '40px', height: '40px', background: '#f59e0b15', border: '1px solid #f59e0b30', borderRadius: '8px', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '18px', color: '#f59e0b' }}>🏢</div>
              <div>
                <p style={{ color: C.text, fontWeight: 700, fontSize: '13px', margin: '0 0 2px' }}>Enterprise Mode</p>
                <p style={{ color: C.muted, fontSize: '12px', margin: 0 }}>Connect to organizational dashboard and receive policies</p>
              </div>
            </div>
            <div
              className="toggle-track"
              style={{ background: enterpriseMode ? '#f59e0b22' : C.surface2, borderColor: enterpriseMode ? '#f59e0b66' : C.border }}
              onClick={handleEnterpriseToggle}
            >
              <div className="toggle-thumb" style={{ left: enterpriseMode ? '22px' : '2px', background: enterpriseMode ? '#f59e0b' : C.muted }} />
            </div>
          </div>

          {/* Sensitivity Slider */}
          <div style={{ display: 'flex', gap: '14px', alignItems: 'flex-start' }}>
            <div style={{ width: '40px', height: '40px', background: '#ef444415', border: '1px solid #ef444430', borderRadius: '8px', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '18px', flexShrink: 0, color: '#ef4444' }}>⚡</div>
            <div style={{ flex: 1 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
                <div>
                  <p style={{ color: C.text, fontWeight: 700, fontSize: '13px', margin: '0 0 2px' }}>Heuristic Sensitivity</p>
                  <p style={{ color: C.muted, fontSize: '12px', margin: 0 }}>Threshold for anomaly detection scoring</p>
                </div>
                <div style={{ textAlign: 'right' }}>
                  <span style={{ color: sensColor, fontWeight: 800, fontSize: '12px', fontFamily: 'monospace', letterSpacing: '1px' }}>{sensLabel}</span>
                  <p style={{ color: C.muted, fontSize: '11px', margin: '2px 0 0', fontFamily: 'monospace' }}>{sensitivity}%</p>
                </div>
              </div>
              <input
                type="range" min="0" max="100" value={sensitivity}
                onChange={e => handleSensitivity(parseInt(e.target.value))}
                style={{
                  width: '100%', height: '6px', borderRadius: '3px', cursor: 'pointer', outline: 'none', border: 'none',
                  background: `linear-gradient(to right, ${C.green} 0%, ${C.orange} 50%, ${C.red} 100%)`,
                  appearance: 'none' as any,
                }}
              />
            </div>
          </div>
        </div>

        {/* SIEM Integration */}
        <div className="settings-card">
          <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '4px' }}>SIEM INTEGRATION</p>
          <p style={{ color: C.muted, fontSize: '11px', marginBottom: '20px' }}>Forward high-severity alerts to Splunk HEC</p>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', marginBottom: '16px' }}>
            <div>
              <label style={{ color: C.muted, fontSize: '10px', fontWeight: 600, letterSpacing: '1px', display: 'block', marginBottom: '6px' }}>SPLUNK HEC URL</label>
              <input
                className="settings-input"
                value={siemUrl}
                onChange={e => setSiemUrl(e.target.value)}
                placeholder="https://splunk.example.com:8088/services/collector"
              />
            </div>
            <div>
              <label style={{ color: C.muted, fontSize: '10px', fontWeight: 600, letterSpacing: '1px', display: 'block', marginBottom: '6px' }}>AUTH TOKEN</label>
              <input
                className="settings-input"
                type="password"
                value={siemToken}
                onChange={e => setSiemToken(e.target.value)}
                placeholder="Splunk HEC authentication token"
              />
            </div>
          </div>
          <button
            onClick={handleSiemSave}
            style={{ background: C.cyan, border: 'none', borderRadius: '6px', color: '#000', padding: '8px 20px', fontWeight: 700, fontSize: '11px', letterSpacing: '0.8px', cursor: 'pointer', fontFamily: 'inherit', transition: 'all 0.2s' }}
          >
            SAVE SIEM CONFIG
          </button>
        </div>

        {/* Whitelist */}
        <div className="settings-card">
          <p style={{ color: C.muted, fontSize: '10px', fontWeight: 700, letterSpacing: '1px', marginBottom: '4px' }}>WHITELIST MANAGEMENT</p>
          <p style={{ color: C.muted, fontSize: '11px', marginBottom: '20px' }}>Exclude files and processes from detection engine</p>

          <div style={{ display: 'flex', gap: '8px', marginBottom: '16px' }}>
            <input
              className="settings-input"
              style={{ flex: 1 }}
              value={newEntity}
              onChange={e => setNewEntity(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && handleAddWhitelist()}
              placeholder="Enter file path or process name..."
            />
            <select
              value={newEntityType}
              onChange={e => setNewEntityType(e.target.value)}
              style={{ background: C.surface2, border: `1px solid ${C.border}`, borderRadius: '6px', color: C.text, padding: '10px 14px', fontSize: '13px', fontFamily: 'inherit', cursor: 'pointer', outline: 'none' }}
            >
              <option value="File">File</option>
              <option value="Process">Process</option>
            </select>
            <button
              onClick={handleAddWhitelist}
              disabled={loading || !newEntity.trim()}
              style={{ background: C.cyan, border: 'none', borderRadius: '6px', color: '#000', padding: '8px 20px', fontWeight: 700, fontSize: '11px', letterSpacing: '0.8px', cursor: loading || !newEntity.trim() ? 'not-allowed' : 'pointer', fontFamily: 'inherit', opacity: !newEntity.trim() ? 0.4 : 1, transition: 'all 0.2s', whiteSpace: 'nowrap' }}
            >
              + ADD
            </button>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
            {whitelist.length === 0 ? (
              <div style={{ textAlign: 'center', padding: '24px 0', color: C.muted, background: C.surface2, borderRadius: '8px', border: `1px solid ${C.border}` }}>
                <p style={{ fontSize: '12px' }}>No whitelisted entities</p>
              </div>
            ) : whitelist.map(entry => (
              <div
                key={entry.id}
                style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 14px', background: C.surface2, borderRadius: '8px', border: `1px solid ${C.border}`, transition: 'background 0.2s' }}
                onMouseEnter={e => (e.currentTarget as HTMLElement).style.background = C.surface}
                onMouseLeave={e => (e.currentTarget as HTMLElement).style.background = C.surface2}
              >
                <div>
                  <p style={{ color: C.text, fontSize: '12px', fontWeight: 600, margin: '0 0 2px', fontFamily: 'monospace' }}>{entry.entity}</p>
                  <p style={{ color: C.muted, fontSize: '10px', margin: 0, textTransform: 'uppercase', letterSpacing: '0.5px' }}>{entry.entity_type}</p>
                </div>
                <button
                  onClick={() => handleRemoveWhitelist(entry.id)}
                  style={{ background: 'transparent', border: `1px solid ${C.border}`, borderRadius: '6px', color: C.muted, padding: '4px 10px', fontSize: '12px', cursor: 'pointer', fontFamily: 'inherit', transition: 'all 0.2s' }}
                  onMouseEnter={e => { (e.currentTarget as HTMLElement).style.borderColor = '#ef444455'; (e.currentTarget as HTMLElement).style.color = C.red; }}
                  onMouseLeave={e => { (e.currentTarget as HTMLElement).style.borderColor = C.border; (e.currentTarget as HTMLElement).style.color = C.muted; }}
                >
                  ✕
                </button>
              </div>
            ))}
          </div>
        </div>

      </div>
    </div>
  );
};