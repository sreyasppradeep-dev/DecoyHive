import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { api } from '../api/client';
import type { GeneratorStatus, LifecycleStatus, SnortAlert, SystemProfile } from '../types/decoyhive';

const GRAFANA_URL = import.meta.env.VITE_GRAFANA_URL ?? 'http://localhost:3000';

export default function Dashboard() {
  const [apiStatus, setApiStatus] = useState<'checking' | 'ok' | 'down'>('checking');
  const [profile, setProfile] = useState<SystemProfile | null>(null);
  const [alerts, setAlerts] = useState<SnortAlert[]>([]);
  const [totalAlerts, setTotalAlerts] = useState(0);
  const [uniqueAttackers, setUniqueAttackers] = useState<string[]>([]);
  const [activeRedirects, setActiveRedirects] = useState<string[]>([]);
  const [genStatus, setGenStatus] = useState<GeneratorStatus | null>(null);
  const [lifecycle, setLifecycle] = useState<LifecycleStatus | null>(null);
  const [deployMode, setDeployMode] = useState<'auto' | 'docker' | 'vagrant'>('auto');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const fetchDashboardData = useCallback(async () => {
    try {
      await api.health();
    } catch {
      return { ok: false as const };
    }

    const [profileRes, alertsRes, statusRes, lifecycleRes] = await Promise.allSettled([
      api.getLatestProfile(),
      api.getAlerts(10),
      api.getGeneratorStatus(),
      api.getLifecycleStatus(),
    ]);

    return { ok: true as const, profileRes, alertsRes, statusRes, lifecycleRes };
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
    if (result.lifecycleRes.status === 'fulfilled') {
      setLifecycle(result.lifecycleRes.value);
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

  const handleDeploy = async () => {
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const res = await api.deployDecoy(deployMode);
      setNotice(`Deployed decoy in ${res.decoy.mode} mode.`);
      await loadData();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Deployment failed');
    } finally {
      setBusy(false);
    }
  };

  const handleStop = async () => {
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const res = await api.stopDecoy('all');
      setNotice(`Stopped: ${res.stopped.length > 0 ? res.stopped.join(', ') : 'no running decoys'}.`);
      await loadData();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Stop failed');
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
            Unified control plane for multi-OS decoy deployment, Snort IDS, and Grafana/Loki/Prometheus telemetry.
          </p>
        </div>
        <div className="form-row" style={{ marginBottom: 0 }}>
          <button className="btn" onClick={() => void loadData()} disabled={busy}>
            Refresh
          </button>
          <button className="btn btn-primary" onClick={() => void handleRunScan()} disabled={busy}>
            {busy ? 'Working...' : 'Run System Scan'}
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
          <div className="card-title">API & Platform</div>
          <div className="kpi-value">
            <span className={`badge ${apiStatus === 'ok' ? 'badge-ok' : apiStatus === 'down' ? 'badge-danger' : 'badge-warn'}`}>
              {apiStatus === 'ok' ? 'Healthy' : apiStatus === 'down' ? 'Offline' : 'Checking'}
            </span>
          </div>
          <div className="kpi-meta">
            Host: {lifecycle?.host_os ?? '—'} ({lifecycle?.firewall_driver ?? '—'})
          </div>
        </div>

        <div className="card">
          <div className="card-title">Decoy Runtime</div>
          <div className="kpi-value" style={{ fontSize: '1.15rem' }}>
            Docker: {lifecycle?.docker_honeypot ?? '—'}
          </div>
          <div className="kpi-meta">Vagrant VM: {lifecycle?.vagrant_vm ?? '—'}</div>
        </div>

        <div className="card">
          <div className="card-title">Snort Alerts</div>
          <div className="kpi-value">{totalAlerts}</div>
          <div className="kpi-meta">
            IDS: {lifecycle?.snort_ids ?? '—'} • Attackers: {uniqueAttackers.length}
          </div>
        </div>

        <div className="card">
          <div className="card-title">Detected Services</div>
          <div className="kpi-value">{servicesCount}</div>
          <div className="kpi-meta">
            Guest OS: {osLabel} • Redirects: {activeRedirects.length}
          </div>
        </div>

        <div className="card">
          <div className="card-title">Host Resources</div>
          <div className="kpi-value">{cpuCores} Cores</div>
          <div className="kpi-meta">
            RAM: {memTotal} • Vagrantfile: {genStatus?.vagrantfile_exists ? 'Ready' : 'None'}
          </div>
        </div>
      </div>

      <section className="card" style={{ marginBottom: '1.5rem' }}>
        <div className="page-header" style={{ marginBottom: '0.65rem' }}>
          <div>
            <h2 className="section-title" style={{ margin: 0 }}>One-Click Decoy Lifecycle</h2>
            <p className="page-subtitle">
              Choose <strong>auto</strong> (Docker for Linux/macOS containers, Vagrant for Windows/BSD VMs) or force a specific driver.
            </p>
          </div>
          <div className="form-row" style={{ marginBottom: 0 }}>
            <select
              aria-label="Decoy deployment mode"
              value={deployMode}
              onChange={(e) => setDeployMode(e.target.value as 'auto' | 'docker' | 'vagrant')}
            >
              <option value="auto">Auto (OS-Aware)</option>
              <option value="docker">Docker Honeypot</option>
              <option value="vagrant">Vagrant VM (VirtualBox)</option>
            </select>
            <button className="btn btn-primary" onClick={() => void handleDeploy()} disabled={busy}>
              Deploy Decoy
            </button>
            <button className="btn btn-danger" onClick={() => void handleStop()} disabled={busy}>
              Stop Decoys
            </button>
          </div>
        </div>
      </section>

      <div className="grid-2">
        <section className="card">
          <h2 className="section-title">Provisioned Grafana Dashboards</h2>
          <p className="page-subtitle" style={{ marginBottom: '0.85rem' }}>
            Observability stack status:{' '}
            <span className={`badge ${lifecycle?.observability.healthy ? 'badge-ok' : 'badge-warn'}`}>
              {lifecycle?.observability.healthy ? 'All Healthy' : `${lifecycle?.observability.running_services.length ?? 0}/4 Active`}
            </span>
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
