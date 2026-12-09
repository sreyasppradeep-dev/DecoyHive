import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client';
import type { LogEntry, SnortAlert } from '../types/decoyhive';

const GRAFANA_URL = import.meta.env.VITE_GRAFANA_URL ?? 'http://localhost:3000';

export default function Logs() {
  const [level, setLevel] = useState('ALL');
  const [logs, setLogs] = useState<LogEntry[]>([]);
  const [alerts, setAlerts] = useState<SnortAlert[]>([]);
  const [error, setError] = useState<string | null>(null);

  const fetchLogsAndAlerts = useCallback(async (targetLevel: string) => {
    return Promise.allSettled([
      api.getLogs(targetLevel, 200),
      api.getAlerts(100),
    ]);
  }, []);

  const applyLogsAndAlerts = useCallback((results: Awaited<ReturnType<typeof fetchLogsAndAlerts>>) => {
    const [logsRes, alertsRes] = results;
    if (logsRes.status === 'fulfilled') {
      setError(null);
      setLogs(logsRes.value.entries);
    } else {
      setError('Failed to fetch logs from /api/logs');
    }
    if (alertsRes.status === 'fulfilled') {
      setAlerts(alertsRes.value.alerts);
    }
  }, []);

  const loadAll = useCallback(async () => {
    const results = await fetchLogsAndAlerts(level);
    applyLogsAndAlerts(results);
  }, [applyLogsAndAlerts, fetchLogsAndAlerts, level]);

  useEffect(() => {
    let active = true;
    void fetchLogsAndAlerts(level).then((results) => {
      if (active) applyLogsAndAlerts(results);
    });
    return () => {
      active = false;
    };
  }, [applyLogsAndAlerts, fetchLogsAndAlerts, level]);

  const badgeClass = (lvl: string) => {
    if (lvl === 'ERROR' || lvl === 'CRITICAL') return 'badge-danger';
    if (lvl === 'WARNING') return 'badge-warn';
    return 'badge-info';
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Alerts & Logs</h1>
          <p className="page-subtitle">
            Inspect Snort IDS alerts and JSON/legacy logs shipped to Grafana Loki by Alloy.
          </p>
        </div>
        <div className="form-row" style={{ marginBottom: 0 }}>
          <select value={level} onChange={(e) => setLevel(e.target.value)} aria-label="Log level filter">
            <option value="ALL">All Levels</option>
            <option value="INFO">INFO</option>
            <option value="WARNING">WARNING</option>
            <option value="ERROR">ERROR</option>
          </select>
          <button className="btn" onClick={() => void loadAll()}>
            Refresh
          </button>
          <a className="btn" href={`${GRAFANA_URL}/explore`} target="_blank" rel="noreferrer">
            Explore in Loki ↗
          </a>
        </div>
      </div>

      {error && <div className="alert-banner alert-error">{error}</div>}

      <section className="card" style={{ marginBottom: '1.25rem' }}>
        <h2 className="section-title">Snort IDS Alerts ({alerts.length})</h2>
        {alerts.length > 0 ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>SID</th>
                  <th>Signature</th>
                  <th>Source IP</th>
                  <th>Dest IP</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((a) => (
                  <tr key={`${a.line}-${a.raw.slice(0, 16)}`}>
                    <td>{a.timestamp ?? '—'}</td>
                    <td>{a.sid ?? '—'}</td>
                    <td>{a.signature}</td>
                    <td>{a.source_ip}{a.source_port ? `:${a.source_port}` : ''}</td>
                    <td>{a.dest_ip}{a.dest_port ? `:${a.dest_port}` : ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="page-subtitle">No Snort alerts parsed yet.</p>
        )}
      </section>

      <section className="card">
        <h2 className="section-title">Application & IDS Logs ({logs.length})</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Source</th>
                <th>Level</th>
                <th>Trace ID</th>
                <th>Message</th>
              </tr>
            </thead>
            <tbody>
              {logs.map((entry, idx) => (
                <tr key={`${entry.source}-${entry.line}-${idx}`}>
                  <td style={{ whiteSpace: 'nowrap' }}>{entry.timestamp ?? '—'}</td>
                  <td>{entry.source}</td>
                  <td>
                    <span className={`badge ${badgeClass(entry.level)}`}>{entry.level}</span>
                  </td>
                  <td>{entry.trace_id ? <code>{entry.trace_id.slice(0, 12)}…</code> : '—'}</td>
                  <td>{entry.message}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
