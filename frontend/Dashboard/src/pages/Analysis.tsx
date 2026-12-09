import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client';
import type { ProfileSummary, SystemProfile } from '../types/decoyhive';

type TabKey = 'services' | 'network' | 'hardware' | 'users' | 'raw';

export default function Analysis() {
  const [profiles, setProfiles] = useState<ProfileSummary[]>([]);
  const [selectedId, setSelectedId] = useState('config');
  const [newProfileId, setNewProfileId] = useState('');
  const [profile, setProfile] = useState<SystemProfile | null>(null);
  const [activeTab, setActiveTab] = useState<TabKey>('services');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadProfilesAndSelection = useCallback(async (targetId: string) => {
    try {
      const [listRes, res] = await Promise.all([api.getProfiles(), api.getProfile(targetId)]);
      setError(null);
      setProfiles(listRes.profiles);
      setProfile(res.profile);
    } catch (e) {
      setProfile(null);
      setError(e instanceof Error ? e.message : 'Unable to load analysis profile');
    }
  }, []);

  useEffect(() => {
    let active = true;
    void Promise.all([api.getProfiles(), api.getProfile('config')])
      .then(([listRes, res]) => {
        if (!active) return;
        setError(null);
        setProfiles(listRes.profiles);
        setProfile(res.profile);
      })
      .catch((e) => {
        if (!active) return;
        setProfile(null);
        setError(e instanceof Error ? e.message : 'Unable to load analysis profile');
      });
    return () => {
      active = false;
    };
  }, []);

  const handleSelectProfile = async (id: string) => {
    setSelectedId(id);
    await loadProfilesAndSelection(id);
  };

  const handleRunScan = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const trimmed = newProfileId.trim();
      const res = await api.runAnalysis(trimmed || undefined);
      setSelectedId(res.profile_id);
      setProfile(res.profile);
      const listRes = await api.getProfiles();
      setProfiles(listRes.profiles);
      setNewProfileId('');
      setNotice(`Saved analysis profile "${res.profile_id}".`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Scan failed');
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (id: string) => {
    if (id === 'config') return;
    setBusy(true);
    setError(null);
    try {
      await api.deleteProfile(id);
      setSelectedId('config');
      await loadProfilesAndSelection('config');
      setNotice(`Deleted profile "${id}".`);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Failed to delete profile');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>System Analysis</h1>
          <p className="page-subtitle">
            Inspect exported host fingerprints from <code>backend/analyzer/config_exports/</code> or trigger a fresh scan.
          </p>
        </div>
      </div>

      {error && <div className="alert-banner alert-error">{error}</div>}
      {notice && <div className="alert-banner alert-success">{notice}</div>}

      <div className="card" style={{ marginBottom: '1.25rem' }}>
        <div className="form-row">
          <label htmlFor="profile-select">Active Profile:</label>
          <select
            id="profile-select"
            value={selectedId}
            onChange={(e) => void handleSelectProfile(e.target.value)}
          >
            {profiles.length === 0 && <option value="config">config</option>}
            {profiles.map((p) => (
              <option key={p.profile_id} value={p.profile_id}>
                {p.profile_id} ({Math.round(p.size_bytes / 1024)} KB)
              </option>
            ))}
          </select>

          {selectedId !== 'config' && (
            <button
              className="btn btn-danger"
              onClick={() => void handleDelete(selectedId)}
              disabled={busy}
            >
              Delete Profile
            </button>
          )}

          <input
            type="text"
            placeholder="Optional new profile ID (e.g. prod-snap)"
            value={newProfileId}
            onChange={(e) => setNewProfileId(e.target.value)}
          />
          <button className="btn btn-primary" onClick={() => void handleRunScan()} disabled={busy}>
            {busy ? 'Running Scan...' : 'Run System Scan'}
          </button>
        </div>
      </div>

      <div className="tab-bar">
        {(['services', 'network', 'hardware', 'users', 'raw'] as TabKey[]).map((tab) => (
          <button
            key={tab}
            className={`btn ${activeTab === tab ? 'btn-primary' : ''}`}
            onClick={() => setActiveTab(tab)}
          >
            {tab.toUpperCase()}
          </button>
        ))}
      </div>

      {profile && activeTab === 'services' && (
        <section className="card">
          <h2 className="section-title">Listening Services & Open Ports</h2>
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
                {(profile.services ?? []).map((svc, idx) => (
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
        </section>
      )}

      {profile && activeTab === 'network' && (
        <div className="grid-2">
          <section className="card">
            <h2 className="section-title">Routing Table</h2>
            <pre className="code-block">{profile.network?.routing_table || 'No routing table captured.'}</pre>
          </section>
          <section className="card">
            <h2 className="section-title">DNS & Firewall Rules</h2>
            <pre className="code-block">
              {`# DNS\n${profile.network?.dns_servers ?? ''}\n\n# Firewall\n${profile.network?.firewall_rules ?? ''}`}
            </pre>
          </section>
        </div>
      )}

      {profile && activeTab === 'hardware' && (
        <div className="grid-2">
          <section className="card">
            <h2 className="section-title">OS & CPU</h2>
            <pre className="code-block">
              {JSON.stringify({ os: profile.os, cpu: profile.hardware?.cpu, memory: profile.hardware?.memory }, null, 2)}
            </pre>
          </section>
          <section className="card">
            <h2 className="section-title">Disk Partitions & Interfaces</h2>
            <pre className="code-block">
              {JSON.stringify(
                {
                  disk: profile.hardware?.disk,
                  network_interfaces: profile.hardware?.network_interfaces,
                },
                null,
                2,
              )}
            </pre>
          </section>
        </div>
      )}

      {profile && activeTab === 'users' && (
        <section className="card">
          <h2 className="section-title">Users & Groups</h2>
          <pre className="code-block">{profile.users?.users || 'No user entries captured.'}</pre>
        </section>
      )}

      {profile && activeTab === 'raw' && (
        <section className="card">
          <h2 className="section-title">Raw Profile JSON</h2>
          <pre className="code-block">{JSON.stringify(profile, null, 2)}</pre>
        </section>
      )}
    </div>
  );
}
