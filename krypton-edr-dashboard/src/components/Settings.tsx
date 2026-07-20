import React, { useState, useEffect, useCallback } from 'react';
import { api, type AppConfig, type WhitelistEntry } from '@/lib/api';
import '../krypton.css';

const Settings: React.FC = () => {
  const [cloudEnabled, setCloudEnabled] = useState(false);
  const [enterpriseMode, setEnterpriseMode] = useState(false);
  const [sensitivity, setSensitivity] = useState(75);
  const [whitelist, setWhitelist] = useState<WhitelistEntry[]>([]);
  const [newEntity, setNewEntity] = useState('');
  const [newEntityType, setNewEntityType] = useState('File');
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    api.loadConfig().then((cfg) => {
      setCloudEnabled(cfg.cloud_enabled);
      setEnterpriseMode(cfg.enterprise_mode);
      setSensitivity(Math.round(cfg.detection_sensitivity * 100));
    }).catch((e) => console.error('[v0] Config load error:', e));
  }, []);

  const persistConfig = useCallback(
    (cloud: boolean, enterprise: boolean, sens: number) => {
      const sensNorm = Math.max(0, Math.min(1, sens / 100));
      api.saveConfig({
        cloudEnabled: cloud,
        enterpriseMode: enterprise,
        detectionSensitivity: sensNorm,
        scanFrequency: 60,
      }).catch((e) => console.error('[v0] Config save error:', e));
    },
    [],
  );

  const handleCloudToggle = () => {
    const next = !cloudEnabled;
    setCloudEnabled(next);
    persistConfig(next, enterpriseMode, sensitivity);
    setSuccess(`Cloud Intelligence Sync ${next ? 'enabled' : 'disabled'}`);
    setTimeout(() => setSuccess(null), 3000);
  };

  const handleEnterpriseToggle = () => {
    const next = !enterpriseMode;
    setEnterpriseMode(next);
    persistConfig(cloudEnabled, next, sensitivity);
    setSuccess(`Enterprise Mode ${next ? 'enabled' : 'disabled'}`);
    setTimeout(() => setSuccess(null), 3000);
  };

  const handleSensitivityChange = (val: number) => {
    setSensitivity(val);
    persistConfig(cloudEnabled, enterpriseMode, val);
  };

  const fetchWhitelist = useCallback(() => {
    api.getWhitelist()
      .then(setWhitelist)
      .catch((e) => console.error('[v0] Whitelist fetch error:', e));
  }, []);

  useEffect(() => {
    fetchWhitelist();
  }, [fetchWhitelist]);

  const handleAddWhitelist = async () => {
    if (!newEntity.trim()) return;
    setError(null);
    setSuccess(null);
    setLoading(true);
    try {
      await api.addWhitelist(newEntity.trim(), newEntityType.toLowerCase());
      setSuccess(`Added "${newEntity}" to whitelist`);
      setNewEntity('');
      fetchWhitelist();
      setTimeout(() => setSuccess(null), 3000);
    } catch (e) {
      setError(`Failed to add whitelist entry`);
    } finally {
      setLoading(false);
    }
  };

  const handleRemoveWhitelist = async (id: number) => {
    setError(null);
    try {
      await api.removeWhitelist(id);
      setSuccess(`Removed from whitelist`);
      fetchWhitelist();
      setTimeout(() => setSuccess(null), 2000);
    } catch (e) {
      setError(`Failed to remove whitelist entry`);
    }
  };

  return (
    <div style={{ 
      backgroundColor: 'var(--bg-base)', 
      color: 'var(--fg-secondary)', 
      minHeight: '100vh',
      padding: '32px'
    }}>
      {/* Header */}
      <div style={{ marginBottom: '32px' }}>
        <h1 style={{ 
          fontSize: '28px',
          fontWeight: 'bold',
          color: 'var(--fg-primary)',
          margin: '0 0 8px 0'
        }}>
          Protection Settings
        </h1>
        <p style={{ color: 'var(--fg-muted)', margin: 0, fontSize: '13px' }}>
          Configure Krypton&apos;s behavior and detection engines
        </p>
      </div>

      {/* Alerts */}
      {error && (
        <div style={{
          padding: '12px 16px',
          backgroundColor: 'rgba(255, 51, 85, 0.1)',
          border: '1px solid var(--accent-red)',
          borderRadius: '4px',
          color: 'var(--accent-red)',
          marginBottom: '16px',
          fontSize: '13px'
        }}>
          ✗ {error}
        </div>
      )}
      {success && (
        <div style={{
          padding: '12px 16px',
          backgroundColor: 'rgba(0, 255, 136, 0.1)',
          border: '1px solid var(--accent-green)',
          borderRadius: '4px',
          color: 'var(--accent-green)',
          marginBottom: '16px',
          fontSize: '13px'
        }}>
          ✓ {success}
        </div>
      )}

      {/* Protection Settings */}
      <div className="glass-lg" style={{ padding: '24px', marginBottom: '24px' }}>
        <h2 style={{ 
          fontSize: '14px',
          fontWeight: '600',
          color: 'var(--fg-primary)',
          margin: '0 0 20px 0',
          textTransform: 'uppercase',
          letterSpacing: '1px',
          display: 'flex',
          alignItems: 'center',
          gap: '8px'
        }}>
          <span>🔒</span> Detection & Response
        </h2>

        {/* Cloud Intelligence */}
        <div style={{
          padding: '16px',
          backgroundColor: 'var(--bg-hover)',
          borderRadius: '4px',
          marginBottom: '12px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          border: '1px solid var(--border-subtle)'
        }}>
          <div>
            <p style={{ margin: '0 0 4px 0', color: 'var(--fg-primary)', fontWeight: '500', fontSize: '13px' }}>
              Cloud Intelligence Sync
            </p>
            <p style={{ margin: 0, color: 'var(--fg-muted)', fontSize: '12px' }}>
              Enable community-driven threat intelligence updates
            </p>
          </div>
          <button
            onClick={handleCloudToggle}
            style={{
              padding: '8px 16px',
              backgroundColor: cloudEnabled ? 'var(--accent-cyan)' : 'var(--border-visible)',
              color: cloudEnabled ? 'var(--bg-deep)' : 'var(--fg-secondary)',
              border: 'none',
              borderRadius: '4px',
              fontWeight: '600',
              cursor: 'pointer',
              fontSize: '12px',
              transition: 'all 0.2s ease',
              boxShadow: cloudEnabled ? '0 0 10px rgba(0, 255, 234, 0.3)' : 'none'
            }}
            onMouseEnter={(e) => {
              if (!cloudEnabled) (e.target as HTMLButtonElement).style.backgroundColor = 'var(--border-visible)';
            }}
            onMouseLeave={(e) => {
              if (!cloudEnabled) (e.target as HTMLButtonElement).style.backgroundColor = 'var(--border-visible)';
            }}
          >
            {cloudEnabled ? 'ENABLED' : 'DISABLED'}
          </button>
        </div>

        {/* Enterprise Mode */}
        <div style={{
          padding: '16px',
          backgroundColor: 'var(--bg-hover)',
          borderRadius: '4px',
          marginBottom: '12px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
          border: '1px solid var(--border-subtle)'
        }}>
          <div>
            <p style={{ margin: '0 0 4px 0', color: 'var(--fg-primary)', fontWeight: '500', fontSize: '13px' }}>
              Enterprise Mode
            </p>
            <p style={{ margin: 0, color: 'var(--fg-muted)', fontSize: '12px' }}>
              Connect to organizational dashboard and receive policies
            </p>
          </div>
          <button
            onClick={handleEnterpriseToggle}
            style={{
              padding: '8px 16px',
              backgroundColor: enterpriseMode ? 'var(--accent-violet)' : 'var(--border-visible)',
              color: enterpriseMode ? 'white' : 'var(--fg-secondary)',
              border: 'none',
              borderRadius: '4px',
              fontWeight: '600',
              cursor: 'pointer',
              fontSize: '12px',
              transition: 'all 0.2s ease',
              boxShadow: enterpriseMode ? '0 0 10px rgba(168, 85, 247, 0.3)' : 'none'
            }}
          >
            {enterpriseMode ? 'ENABLED' : 'DISABLED'}
          </button>
        </div>

        {/* Heuristic Sensitivity */}
        <div style={{
          padding: '16px',
          backgroundColor: 'var(--bg-hover)',
          borderRadius: '4px',
          border: '1px solid var(--border-subtle)'
        }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
            <div>
              <p style={{ margin: '0 0 4px 0', color: 'var(--fg-primary)', fontWeight: '500', fontSize: '13px' }}>
                Heuristic Sensitivity
              </p>
              <p style={{ margin: 0, color: 'var(--fg-muted)', fontSize: '12px' }}>
                Adjust threshold for anomaly detection
              </p>
            </div>
            <span style={{ 
              color: 'var(--accent-amber)', 
              fontWeight: '600',
              fontSize: '14px',
              fontFamily: '"JetBrains Mono", monospace'
            }}>
              {sensitivity}%
            </span>
          </div>
          <input
            type="range"
            min="0"
            max="100"
            value={sensitivity}
            onChange={(e) => handleSensitivityChange(parseInt(e.target.value))}
            style={{
              width: '100%',
              height: '6px',
              background: `linear-gradient(to right, var(--accent-amber), var(--accent-red))`,
              borderRadius: '3px',
              outline: 'none',
              WebkitAppearance: 'none',
              appearance: 'none',
              cursor: 'pointer'
            } as React.CSSProperties}
          />
          <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '8px', fontSize: '11px', color: 'var(--fg-muted)' }}>
            <span>Permissive</span>
            <span>Balanced</span>
            <span>Aggressive</span>
          </div>
        </div>
      </div>

      {/* Whitelist Management */}
      <div className="glass-lg" style={{ padding: '24px' }}>
        <h2 style={{ 
          fontSize: '14px',
          fontWeight: '600',
          color: 'var(--fg-primary)',
          margin: '0 0 20px 0',
          textTransform: 'uppercase',
          letterSpacing: '1px',
          display: 'flex',
          alignItems: 'center',
          gap: '8px'
        }}>
          <span>✓</span> Whitelist Management
        </h2>

        {/* Add Entry */}
        <div style={{
          display: 'flex',
          gap: '8px',
          marginBottom: '16px'
        }}>
          <input
            type="text"
            placeholder="Enter file path or process name..."
            value={newEntity}
            onChange={(e) => setNewEntity(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !loading) {
                handleAddWhitelist();
              }
            }}
            style={{
              flex: 1,
              padding: '10px 12px',
              backgroundColor: 'var(--bg-hover)',
              color: 'var(--fg-primary)',
              border: '1px solid var(--border-subtle)',
              borderRadius: '4px',
              fontFamily: '"JetBrains Mono", monospace',
              fontSize: '13px',
              outline: 'none'
            }}
          />
          <select
            value={newEntityType}
            onChange={(e) => setNewEntityType(e.target.value)}
            style={{
              padding: '10px 12px',
              backgroundColor: 'var(--bg-hover)',
              color: 'var(--fg-primary)',
              border: '1px solid var(--border-subtle)',
              borderRadius: '4px',
              fontSize: '13px',
              outline: 'none',
              cursor: 'pointer'
            }}
          >
            <option>File</option>
            <option>Process</option>
            <option>Domain</option>
          </select>
          <button
            onClick={handleAddWhitelist}
            disabled={loading}
            style={{
              padding: '10px 16px',
              backgroundColor: 'var(--accent-green)',
              color: 'var(--bg-deep)',
              border: 'none',
              borderRadius: '4px',
              fontWeight: '600',
              cursor: loading ? 'not-allowed' : 'pointer',
              fontSize: '12px',
              opacity: loading ? 0.7 : 1,
              transition: 'all 0.2s ease',
              boxShadow: '0 0 10px rgba(0, 255, 136, 0.2)'
            }}
          >
            {loading ? '⟳' : '+ Add'}
          </button>
        </div>

        {/* Whitelist Table */}
        <div style={{
          backgroundColor: 'var(--bg-hover)',
          borderRadius: '4px',
          border: '1px solid var(--border-subtle)',
          overflow: 'hidden'
        }}>
          {whitelist.length === 0 ? (
            <div style={{
              padding: '24px',
              textAlign: 'center',
              color: 'var(--fg-muted)',
              fontSize: '13px'
            }}>
              No whitelisted entities
            </div>
          ) : (
            <div style={{ maxHeight: '300px', overflowY: 'auto' }}>
              {whitelist.map((entry, idx) => (
                <div
                  key={entry.id}
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    padding: '12px',
                    borderTop: idx > 0 ? '1px solid var(--border-subtle)' : 'none'
                  }}
                >
                  <div>
                    <p style={{ margin: '0 0 2px 0', color: 'var(--fg-primary)', fontSize: '12px', fontFamily: '"JetBrains Mono", monospace', wordBreak: 'break-all' }}>
                      {entry.entity}
                    </p>
                    <p style={{ margin: 0, color: 'var(--fg-muted)', fontSize: '11px' }}>
                      Type: {entry.entity_type}
                    </p>
                  </div>
                  <button
                    onClick={() => handleRemoveWhitelist(entry.id)}
                    style={{
                      padding: '4px 8px',
                      backgroundColor: 'transparent',
                      color: 'var(--accent-red)',
                      border: '1px solid var(--accent-red)',
                      borderRadius: '3px',
                      fontSize: '11px',
                      fontWeight: '600',
                      cursor: 'pointer',
                      transition: 'all 0.2s ease'
                    }}
                    onMouseEnter={(e) => {
                      (e.target as HTMLButtonElement).style.backgroundColor = 'var(--accent-red)';
                      (e.target as HTMLButtonElement).style.color = 'var(--bg-deep)';
                    }}
                    onMouseLeave={(e) => {
                      (e.target as HTMLButtonElement).style.backgroundColor = 'transparent';
                      (e.target as HTMLButtonElement).style.color = 'var(--accent-red)';
                    }}
                  >
                    Remove
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default Settings;