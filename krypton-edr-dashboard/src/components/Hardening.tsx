import React, { useEffect, useState, useCallback } from 'react';
import { api, type Recommendation, type HardeningResponse } from '@/lib/api';
import '../krypton.css';

const Hardening: React.FC = () => {
  const [recommendations, setRecommendations] = useState<Recommendation[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [refreshing, setRefreshing] = useState(false);

  const fetchRecommendations = useCallback(async () => {
    setLoading(true);
    try {
      const data = await api.getHardeningRecommendations();
      setRecommendations(data.recommendations);
      setError('');
    } catch (e) {
      setError(String(e));
      console.error('[v0] Failed to fetch hardening recommendations:', e);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchRecommendations();
  }, [fetchRecommendations]);

  const handleRefresh = async () => {
    setRefreshing(true);
    await fetchRecommendations();
    setRefreshing(false);
  };

  const passedCount = recommendations.filter((r) => r.status === 'passed').length;
  const failedCount = recommendations.filter((r) => r.status === 'failed').length;
  const score = recommendations.length > 0 ? Math.round((passedCount / recommendations.length) * 100) : 0;

  const getScoreColor = () => {
    if (score >= 80) return 'var(--accent-green)';
    if (score >= 60) return 'var(--accent-amber)';
    return 'var(--accent-red)';
  };

  const getScoreBgColor = () => {
    if (score >= 80) return 'rgba(0, 255, 136, 0.1)';
    if (score >= 60) return 'rgba(255, 184, 0, 0.1)';
    return 'rgba(255, 51, 85, 0.1)';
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
          System Hardening
        </h1>
        <p style={{ color: 'var(--fg-muted)', margin: 0, fontSize: '13px' }}>
          Recommendations to secure this device
        </p>
      </div>

      {error && (
        <div style={{
          padding: '12px 16px',
          backgroundColor: 'rgba(255, 51, 85, 0.1)',
          border: '1px solid var(--accent-red)',
          borderRadius: '4px',
          color: 'var(--accent-red)',
          marginBottom: '24px',
          fontSize: '13px'
        }}>
          ✗ Failed to load recommendations: {error}
        </div>
      )}

      {/* Score Card */}
      <div className="glass-lg" style={{
        padding: '32px',
        marginBottom: '32px',
        backgroundColor: getScoreBgColor(),
        border: `1px solid ${getScoreColor()}`,
        textAlign: 'center'
      }}>
        <div style={{ marginBottom: '16px' }}>
          <div style={{
            display: 'inline-flex',
            alignItems: 'center',
            justifyContent: 'center',
            width: '120px',
            height: '120px',
            borderRadius: '50%',
            backgroundColor: 'var(--bg-hover)',
            border: `4px solid ${getScoreColor()}`,
            fontSize: '48px',
            fontWeight: 'bold',
            color: getScoreColor(),
            fontFamily: '"JetBrains Mono", monospace',
            boxShadow: `0 0 20px ${getScoreColor()}`
          }}>
            {score}%
          </div>
        </div>
        <h2 style={{ 
          fontSize: '18px',
          fontWeight: '600',
          color: 'var(--fg-primary)',
          margin: '16px 0 0 0'
        }}>
          {score >= 80 ? 'System Secure' : score >= 60 ? 'Needs Attention' : 'At Risk'}
        </h2>
        <p style={{ color: 'var(--fg-muted)', fontSize: '13px', margin: '8px 0 16px 0' }}>
          {passedCount} passed • {failedCount} failed
        </p>
        <button
          onClick={handleRefresh}
          disabled={refreshing}
          style={{
            padding: '10px 16px',
            backgroundColor: 'transparent',
            color: getScoreColor(),
            border: `1px solid ${getScoreColor()}`,
            borderRadius: '4px',
            fontWeight: '600',
            fontSize: '12px',
            cursor: refreshing ? 'not-allowed' : 'pointer',
            transition: 'all 0.2s ease',
            opacity: refreshing ? 0.7 : 1,
            letterSpacing: '0.5px'
          }}
          onMouseEnter={(e) => {
            if (!refreshing) {
              (e.target as HTMLButtonElement).style.backgroundColor = getScoreColor();
              (e.target as HTMLButtonElement).style.color = 'var(--bg-deep)';
            }
          }}
          onMouseLeave={(e) => {
            (e.target as HTMLButtonElement).style.backgroundColor = 'transparent';
            (e.target as HTMLButtonElement).style.color = getScoreColor();
          }}
        >
          {refreshing ? '⟳' : '🔄'} Refresh
        </button>
      </div>

      {/* Recommendations */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: '16px' }}>
        {loading ? (
          <div style={{ gridColumn: '1 / -1', textAlign: 'center', padding: '40px', color: 'var(--fg-muted)' }}>
            <div style={{ marginBottom: '12px' }}>Loading recommendations...</div>
          </div>
        ) : recommendations.length === 0 ? (
          <div style={{ gridColumn: '1 / -1', textAlign: 'center', padding: '40px', color: 'var(--accent-green)' }}>
            ✓ All checks passed!
          </div>
        ) : (
          recommendations.map((rec) => {
            const isPassed = rec.status === 'passed';
            const borderColor = isPassed ? 'var(--accent-green)' : 'var(--accent-red)';
            const bgColor = isPassed ? 'rgba(0, 255, 136, 0.05)' : 'rgba(255, 51, 85, 0.05)';

            return (
              <div
                key={rec.id}
                className="glass"
                style={{
                  padding: '20px',
                  borderLeft: `4px solid ${borderColor}`,
                  backgroundColor: bgColor,
                  transition: 'all 0.2s ease',
                  border: `1px solid ${borderColor}`
                }}
                onMouseEnter={(e) => {
                  (e.currentTarget as HTMLDivElement).style.transform = 'translateY(-2px)';
                }}
                onMouseLeave={(e) => {
                  (e.currentTarget as HTMLDivElement).style.transform = 'translateY(0)';
                }}
              >
                <div style={{ display: 'flex', alignItems: 'start', gap: '12px', marginBottom: '8px' }}>
                  <div style={{
                    width: '24px',
                    height: '24px',
                    borderRadius: '50%',
                    backgroundColor: borderColor,
                    display: 'flex',
                    alignItems: 'center',
                    justifyContent: 'center',
                    color: 'var(--bg-deep)',
                    fontWeight: 'bold',
                    fontSize: '14px',
                    flexShrink: 0
                  }}>
                    {isPassed ? '✓' : '✕'}
                  </div>
                  <div style={{ flex: 1 }}>
                    <h3 style={{
                      margin: 0,
                      color: 'var(--fg-primary)',
                      fontWeight: '600',
                      fontSize: '13px'
                    }}>
                      {rec.name}
                    </h3>
                    <p style={{
                      margin: '4px 0 0 0',
                      color: 'var(--fg-muted)',
                      fontSize: '12px'
                    }}>
                      {rec.description}
                    </p>
                  </div>
                  <span style={{
                    padding: '4px 10px',
                    backgroundColor: borderColor,
                    color: 'var(--bg-deep)',
                    borderRadius: '3px',
                    fontSize: '10px',
                    fontWeight: '700',
                    textTransform: 'uppercase',
                    whiteSpace: 'nowrap',
                    letterSpacing: '0.5px'
                  }}>
                    {isPassed ? 'PASS' : 'FAIL'}
                  </span>
                </div>
              </div>
            );
          })
        )}
      </div>

      {/* Summary Stats */}
      {recommendations.length > 0 && (
        <div style={{
          marginTop: '32px',
          padding: '20px',
          backgroundColor: 'var(--bg-hover)',
          border: '1px solid var(--border-subtle)',
          borderRadius: '8px',
          display: 'grid',
          gridTemplateColumns: 'repeat(3, 1fr)',
          gap: '16px',
          textAlign: 'center'
        }}>
          <div>
            <p style={{ color: 'var(--fg-muted)', fontSize: '11px', margin: '0 0 4px 0', textTransform: 'uppercase' }}>
              Total Checks
            </p>
            <p style={{ 
              fontSize: '24px',
              fontWeight: 'bold',
              color: 'var(--fg-primary)',
              margin: 0,
              fontFamily: '"JetBrains Mono", monospace'
            }}>
              {recommendations.length}
            </p>
          </div>
          <div>
            <p style={{ color: 'var(--accent-green)', fontSize: '11px', margin: '0 0 4px 0', textTransform: 'uppercase' }}>
              Passed
            </p>
            <p style={{ 
              fontSize: '24px',
              fontWeight: 'bold',
              color: 'var(--accent-green)',
              margin: 0,
              fontFamily: '"JetBrains Mono", monospace'
            }}>
              {passedCount}
            </p>
          </div>
          <div>
            <p style={{ color: 'var(--accent-red)', fontSize: '11px', margin: '0 0 4px 0', textTransform: 'uppercase' }}>
              Failed
            </p>
            <p style={{ 
              fontSize: '24px',
              fontWeight: 'bold',
              color: 'var(--accent-red)',
              margin: 0,
              fontFamily: '"JetBrains Mono", monospace'
            }}>
              {failedCount}
            </p>
          </div>
        </div>
      )}
    </div>
  );
};

export default Hardening;