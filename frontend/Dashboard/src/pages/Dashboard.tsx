import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import type { GeneratorStatus, SnortAlert, SystemProfile } from '../types/decoyhive';

const GRAFANA_URL = import.meta.env.VITE_GRAFANA_URL ?? 'http://localhost:3000';

export default function Dashboard() {
  const [apiStatus, setApiStatus] = useState<'checking' | 'ok' | 'down'>('checking');
  const [profile, setProfile] = useState<SystemProfile | null>(null);
  const [alerts, setAlerts] = useState<SnortAlert[]>([]);
  const [totalAlerts, setTotalAlerts] = useState(0);
  const [uniqueAttackers, setUniqueAttackers] = useState<string[]>([]);
  const [activeRedirects, setActiveRedirects] = useState<string[]>([]);
  const [genStatus, setGenStatus] = useState<GeneratorStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchDashboardData = useCallback(async () => {
    try {
      await api.health();
    } catch {
      return { ok: false as const };
    }

    const [profileRes, alertsRes, statusRes] = await Promise.allSettled([
      api.getLatestProfile(),
      api.getAlerts(10),
      api.getGeneratorStatus(),
    ]);

    return { ok: true as const, profileRes, alertsRes, statusRes };
  }, []);

  const applyDashboardData = useCallback((result: Awaited<ReturnType<typeof fetchDashboardData>>) => {
    if (!result.ok) {
      setApiStatus('down');
      setError('Cannot reach DecoyHive API at /api/health. Ensure FastAPI is running on port 8000.');
      return;
    }

    setApiStatus('ok');
    setError(null);

    if (result.profileRes.status === 'fulfilled') {
      setProfile(result.profileRes.value.profile);
    }
    if (result.alertsRes.status === 'fulfilled') {
      setAlerts(result.alertsRes.value.alerts);
      setTotalAlerts(result.alertsRes.value.total_alerts);
      setUniqueAttackers(result.alertsRes.value.unique_attackers);
      setActiveRedirects(result.alertsRes.value.active_redirects);
    }
    if (result.statusRes.status === 'fulfilled') {
      setGenStatus(result.statusRes.value);
    }
  }, []);

  const loadData = useCallback(async () => {
    const result = await fetchDashboardData();
    applyDashboardData(result);
  }, [applyDashboardData, fetchDashboardData]);

  useEffect(() => {
    let active = true;
    void fetchDashboardData().then((result) => {
      if (active) applyDashboardData(result);
    });
    return () => {
      active = false;
    };
  }, [applyDashboardData, fetchDashboardData]);

  const handleRunScan = async () => {
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const res = await api.runAnalysis();
      setProfile(res.profile);
      setNotice('System analysis completed and exported to config.json.');
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to run analysis');
    } finally {
      setBusy(false);
    }
  };

  const servicesCount = profile?.services?.length ?? 0;
  const osLabel = profile?.os?.detected_distro || profile?.os?.os || 'Unknown';
  const cpuCores = profile?.hardware?.cpu?.cores ?? '—';
  const memTotal = profile?.hardware?.memory?.total ?? '—';

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Security & Telemetry Overview</h1>
          <p className="page-subtitle">
            Control plane for DecoyHive system profiling, honeypot configs, and Grafana/Loki/Prometheus telemetry.
          </p>
        </div>
        <div className="form-row" style={{ marginBottom: 0 }}>
          <button className="btn" onClick={() => void loadData()} disabled={busy}>
            Refresh
          </button>
          <button className="btn btn-primary" onClick={() => void handleRunScan()} disabled={busy}>
            {busy ? 'Scanning...' : 'Run System Scan'}
          </button>
          <a className="btn" href={`${GRAFANA_URL}/d/decoyhive-overview`} target="_blank" rel="noreferrer">
            Open Grafana ↗
          </a>
        </div>
      </div>

      {error && <div className="alert-banner alert-error">{error}</div>}
      {notice && <div className="alert-banner alert-success">{notice}</div>}

      <div className="kpi-grid">
        <div className="card">
          <div className="card-title">API & Telemetry</div>
          <div className="kpi-value">
            <span className={`badge ${apiStatus === 'ok' ? 'badge-ok' : apiStatus === 'down' ? 'badge-danger' : 'badge-warn'}`}>
              {apiStatus === 'ok' ? 'Healthy' : apiStatus === 'down' ? 'Offline' : 'Checking'}
            </span>
          </div>
          <div className="kpi-meta">Prometheus scrape: /metrics</div>
        </div>

        <div className="card">
          <div className="card-title">Detected Services</div>
          <div className="kpi-value">{servicesCount}</div>
          <div className="kpi-meta">Host OS: {osLabel}</div>
        </div>

        <div className="card">
          <div className="card-title">Snort Alerts</div>
          <div className="kpi-value">{totalAlerts}</div>
          <div className="kpi-meta">Unique attackers: {uniqueAttackers.length}</div>
        </div>

        <div className="card">
          <div className="card-title">Active Redirects</div>
          <div className="kpi-value">{activeRedirects.length}</div>
          <div className="kpi-meta">
            Vagrantfile: {genStatus?.vagrantfile_exists ? 'Ready' : 'Not generated'}
          </div>
        </div>

        <div className="card">
          <div className="card-title">Host Resources</div>
          <div className="kpi-value">{cpuCores} Cores</div>
          <div className="kpi-meta">Memory: {memTotal}</div>
        </div>
      </div>

      <div className="grid-2">
        <section className="card">
          <h2 className="section-title">Provisioned Grafana Dashboards</h2>
          <p className="page-subtitle" style={{ marginBottom: '0.85rem' }}>
            Metrics (Prometheus), logs (Loki + Alloy), and traces (Tempo + OpenTelemetry) are provisioned as code in{' '}
            <code>observability/grafana/provisioning/</code>.
          </p>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Dashboard</th>
                  <th>Datasources</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>DecoyHive Security & IDS Overview</td>
                  <td>Prometheus + Loki</td>
                  <td>
                    <a href={`${GRAFANA_URL}/d/decoyhive-overview`} target="_blank" rel="noreferrer">
                      Open ↗
                    </a>
                  </td>
                </tr>
                <tr>
                  <td>Host & Container Infrastructure</td>
                  <td>Prometheus (node_exporter + cAdvisor)</td>
                  <td>
                    <a href={`${GRAFANA_URL}/d/decoyhive-infra`} target="_blank" rel="noreferrer">
                      Open ↗
                    </a>
                  </td>
                </tr>
                <tr>
                  <td>API & Telemetry Health</td>
                  <td>Prometheus + Loki + Tempo</td>
                  <td>
                    <a href={`${GRAFANA_URL}/d/decoyhive-api-traces`} target="_blank" rel="noreferrer">
                      Open ↗
                    </a>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>

        <section className="card">
          <h2 className="section-title">Listening Services Snapshot</h2>
          {profile?.services && profile.services.length > 0 ? (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Port</th>
                    <th>Service</th>
                    <th>Process</th>
                    <th>PID</th>
                  </tr>
                </thead>
                <tbody>
                  {profile.services.slice(0, 8).map((svc, idx) => (
                    <tr key={`${svc.port}-${svc.pid}-${idx}`}>
                      <td>{svc.port}</td>
                      <td>{svc.service}</td>
                      <td>{svc.process_name}</td>
                      <td>{svc.pid}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="page-subtitle">
              No profile loaded yet. Click <strong>Run System Scan</strong> or inspect{' '}
              <Link to="/analysis">System Analysis</Link>.
            </p>
          )}
        </section>
      </div>

      <section className="card">
        <div className="page-header" style={{ marginBottom: '0.75rem' }}>
          <h2 className="section-title" style={{ margin: 0 }}>Recent Snort IDS Alerts</h2>
          <Link to="/logs">View all alerts & logs →</Link>
        </div>
        {alerts.length > 0 ? (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>SID</th>
                  <th>Signature</th>
                  <th>Source</th>
                  <th>Destination</th>
                </tr>
              </thead>
              <tbody>
                {alerts.map((alert) => (
                  <tr key={`${alert.line}-${alert.source_ip}`}>
                    <td>{alert.timestamp ?? '—'}</td>
                    <td>{alert.sid ?? '—'}</td>
                    <td>{alert.signature}</td>
                    <td>
                      {alert.source_ip}
                      {alert.source_port ? `:${alert.source_port}` : ''}
                    </td>
                    <td>
                      {alert.dest_ip}
                      {alert.dest_port ? `:${alert.dest_port}` : ''}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p className="page-subtitle">
            No Snort alerts found yet in <code>backend/generator/snort_config/logs/alert</code>.
          </p>
        )}
      </section>
    </div>
  );
}
