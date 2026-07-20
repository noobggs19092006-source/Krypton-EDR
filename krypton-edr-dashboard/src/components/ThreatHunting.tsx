import React, { useState } from 'react';
import { api, type QueryResult, type HuntingQueryResponse } from '@/lib/api';
import '../krypton.css';

const EXAMPLE_QUERIES = [
  { name: 'High Severity Threats', query: 'SELECT * FROM threats WHERE severity >= 70' },
  { name: 'Recent Quarantines', query: 'SELECT * FROM quarantine WHERE timestamp > now() - 24h' },
  { name: 'Suspicious Processes', query: 'SELECT * FROM processes WHERE anomaly_score > 80' },
  { name: 'Network Connections', query: 'SELECT * FROM network WHERE destination LIKE "*.ru" OR "*.cn"' },
  { name: 'File Modifications', query: 'SELECT * FROM file_events WHERE action = "modify" AND critical = true' },
];

const ThreatHunting: React.FC = () => {
  const [query, setQuery] = useState(EXAMPLE_QUERIES[0].query);
  const [results, setResults] = useState<QueryResult[]>([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rowCount, setRowCount] = useState(0);

  const executeQuery = async () => {
    if (!query.trim()) return;
    
    setLoading(true);
    setError(null);
    setResults([]);
    setRowCount(0);

    try {
      const result = await api.executeHuntingQuery(query.trim());
      setResults(result.results);
      setRowCount(result.row_count);
    } catch (e) {
      setError(`Query error: ${String(e)}`);
      console.error('[v0] Query execution failed:', e);
    } finally {
      setLoading(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
  };

  return (
    <div style={{ 
      backgroundColor: 'var(--bg-base)', 
      color: 'var(--fg-secondary)', 
      minHeight: '100vh',
      padding: '32px',
      display: 'grid',
      gridTemplateColumns: '1fr 1fr',
      gap: '24px'
    }}>
      {/* Left: Query Editor */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <div>
          <h1 style={{ 
            fontSize: '28px',
            fontWeight: 'bold',
            color: 'var(--fg-primary)',
            margin: '0 0 8px 0'
          }}>
            Threat Hunting
          </h1>
          <p style={{ color: 'var(--fg-muted)', margin: 0, fontSize: '13px' }}>
            Use SQL-like DSL to query historical threat data
          </p>
        </div>

        {/* Query Editor */}
        <div className="glass-lg" style={{ padding: '16px', flex: 1, display: 'flex', flexDirection: 'column' }}>
          <label style={{ 
            fontSize: '12px',
            fontWeight: '600',
            color: 'var(--fg-primary)',
            textTransform: 'uppercase',
            letterSpacing: '1px',
            marginBottom: '8px',
            display: 'block'
          }}>
            DSL Query
          </label>
          <textarea
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            style={{
              flex: 1,
              padding: '12px',
              backgroundColor: 'var(--bg-hover)',
              color: 'var(--fg-primary)',
              border: '1px solid var(--border-subtle)',
              borderRadius: '4px',
              fontFamily: '"JetBrains Mono", monospace',
              fontSize: '12px',
              outline: 'none',
              lineHeight: '1.5',
              resize: 'none',
              minHeight: '200px'
            }}
            placeholder="SELECT * FROM threats WHERE severity >= 70"
          />
          <p style={{ 
            fontSize: '11px', 
            color: 'var(--fg-muted)', 
            margin: '8px 0 0 0',
            fontFamily: '"JetBrains Mono", monospace'
          }}>
            Supported fields: id, threat_type, severity, file_path, process_name, description
          </p>
        </div>

        {/* Quick Examples */}
        <div className="glass-lg" style={{ padding: '16px' }}>
          <label style={{ 
            fontSize: '12px',
            fontWeight: '600',
            color: 'var(--fg-primary)',
            textTransform: 'uppercase',
            letterSpacing: '1px',
            marginBottom: '8px',
            display: 'block'
          }}>
            Quick Examples
          </label>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '6px' }}>
            {EXAMPLE_QUERIES.map((ex, idx) => (
              <button
                key={idx}
                onClick={() => setQuery(ex.query)}
                style={{
                  padding: '8px 12px',
                  backgroundColor: 'var(--bg-hover)',
                  color: 'var(--fg-secondary)',
                  border: '1px solid var(--border-subtle)',
                  borderRadius: '4px',
                  fontSize: '12px',
                  textAlign: 'left',
                  cursor: 'pointer',
                  transition: 'all 0.2s ease',
                  fontFamily: '"JetBrains Mono", monospace'
                }}
                onMouseEnter={(e) => {
                  (e.target as HTMLButtonElement).style.borderColor = 'var(--accent-cyan)';
                  (e.target as HTMLButtonElement).style.color = 'var(--accent-cyan)';
                }}
                onMouseLeave={(e) => {
                  (e.target as HTMLButtonElement).style.borderColor = 'var(--border-subtle)';
                  (e.target as HTMLButtonElement).style.color = 'var(--fg-secondary)';
                }}
              >
                {ex.name}
              </button>
            ))}
          </div>
        </div>

        {/* Execute Button */}
        <button
          onClick={executeQuery}
          disabled={loading}
          style={{
            padding: '12px 24px',
            backgroundColor: loading ? 'var(--fg-muted)' : 'var(--accent-cyan)',
            color: 'var(--bg-deep)',
            border: 'none',
            borderRadius: '6px',
            fontWeight: '600',
            fontSize: '14px',
            cursor: loading ? 'not-allowed' : 'pointer',
            transition: 'all 0.2s ease',
            opacity: loading ? 0.7 : 1,
            boxShadow: '0 0 20px rgba(0, 255, 234, 0.3)',
            letterSpacing: '0.5px'
          }}
          onMouseEnter={(e) => {
            if (!loading) {
              (e.target as HTMLButtonElement).style.boxShadow = '0 0 30px rgba(0, 255, 234, 0.5)';
            }
          }}
          onMouseLeave={(e) => {
            (e.target as HTMLButtonElement).style.boxShadow = '0 0 20px rgba(0, 255, 234, 0.3)';
          }}
        >
          {loading ? '⟳ Running...' : '▶ Run Query'}
        </button>
      </div>

      {/* Right: Results */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
        <div>
          <h2 style={{ 
            fontSize: '16px',
            fontWeight: '600',
            color: 'var(--fg-primary)',
            margin: 0,
            display: 'flex',
            alignItems: 'center',
            gap: '8px'
          }}>
            <span>📊</span> Query Results
            <span style={{ fontSize: '12px', color: 'var(--fg-muted)' }}>
              ({rowCount} rows)
            </span>
          </h2>
        </div>

        {error && (
          <div style={{
            padding: '12px 16px',
            backgroundColor: 'rgba(255, 51, 85, 0.1)',
            border: '1px solid var(--accent-red)',
            borderRadius: '4px',
            color: 'var(--accent-red)',
            fontSize: '12px',
            fontFamily: '"JetBrains Mono", monospace'
          }}>
            ✗ {error}
          </div>
        )}

        {/* Results Container */}
        <div className="glass-lg" style={{ 
          padding: '16px', 
          flex: 1, 
          overflow: 'hidden',
          display: 'flex',
          flexDirection: 'column'
        }}>
          {loading ? (
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              height: '100%',
              color: 'var(--fg-muted)',
              flexDirection: 'column',
              gap: '12px'
            }}>
              <div style={{
                width: '32px',
                height: '32px',
                border: '2px solid var(--border-subtle)',
                borderTopColor: 'var(--accent-cyan)',
                borderRadius: '50%',
                animation: 'spin 1s linear infinite'
              }} />
              <span style={{ fontSize: '13px' }}>Executing query...</span>
            </div>
          ) : results.length === 0 ? (
            <div style={{
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              height: '100%',
              color: 'var(--fg-muted)',
              textAlign: 'center',
              fontSize: '13px'
            }}>
              {query ? 'No results found' : 'Enter a query to begin'}
            </div>
          ) : (
            <div style={{ overflowY: 'auto', display: 'flex', flexDirection: 'column', gap: '8px' }}>
              {results.map((result, idx) => (
                <div
                  key={result.id}
                  style={{
                    padding: '12px',
                    backgroundColor: 'var(--bg-hover)',
                    borderRadius: '4px',
                    border: `1px solid ${result.severity === 'critical' ? 'var(--accent-red)' : result.severity === 'high' ? 'var(--accent-amber)' : 'var(--border-subtle)'}`,
                    borderLeft: `4px solid ${result.severity === 'critical' ? 'var(--accent-red)' : result.severity === 'high' ? 'var(--accent-amber)' : 'var(--accent-cyan)'}`
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'start', marginBottom: '8px' }}>
                    <div>
                      <p style={{ margin: '0 0 4px 0', color: 'var(--fg-primary)', fontWeight: '600', fontSize: '12px' }}>
                        {result.type}
                      </p>
                      <p style={{ margin: 0, color: 'var(--fg-muted)', fontSize: '11px', fontFamily: '"JetBrains Mono", monospace' }}>
                        ID: {result.id}
                      </p>
                    </div>
                    <span style={{
                      padding: '2px 8px',
                      backgroundColor: result.severity === 'critical' ? 'var(--accent-red)' : result.severity === 'high' ? 'var(--accent-amber)' : 'var(--accent-green)',
                      color: 'var(--bg-deep)',
                      borderRadius: '2px',
                      fontSize: '10px',
                      fontWeight: '700',
                      textTransform: 'uppercase'
                    }}>
                      {result.severity}
                    </span>
                  </div>
                  <div style={{
                    fontSize: '11px',
                    color: 'var(--fg-muted)',
                    fontFamily: '"JetBrains Mono", monospace',
                    backgroundColor: 'var(--bg-base)',
                    padding: '8px',
                    borderRadius: '2px',
                    maxHeight: '80px',
                    overflowY: 'auto',
                    wordBreak: 'break-all'
                  }}>
                    <pre style={{ margin: 0, whiteSpace: 'pre-wrap' }}>
                      {JSON.stringify(result.details, null, 2)}
                    </pre>
                  </div>
                  <button
                    onClick={() => copyToClipboard(JSON.stringify(result))}
                    style={{
                      marginTop: '8px',
                      padding: '4px 8px',
                      backgroundColor: 'transparent',
                      color: 'var(--accent-cyan)',
                      border: '1px solid var(--accent-cyan)',
                      borderRadius: '2px',
                      fontSize: '10px',
                      cursor: 'pointer',
                      fontWeight: '600',
                      transition: 'all 0.2s ease'
                    }}
                    onMouseEnter={(e) => {
                      (e.target as HTMLButtonElement).style.backgroundColor = 'var(--accent-cyan)';
                      (e.target as HTMLButtonElement).style.color = 'var(--bg-deep)';
                    }}
                    onMouseLeave={(e) => {
                      (e.target as HTMLButtonElement).style.backgroundColor = 'transparent';
                      (e.target as HTMLButtonElement).style.color = 'var(--accent-cyan)';
                    }}
                  >
                    Copy
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        <style>{`
          @keyframes spin {
            from { transform: rotate(0deg); }
            to { transform: rotate(360deg); }
          }
        `}</style>
      </div>
    </div>
  );
};

export default ThreatHunting;