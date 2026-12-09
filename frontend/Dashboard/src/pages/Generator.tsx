import { useCallback, useEffect, useState } from 'react';
import { api } from '../api/client';
import type { GeneratorStatus, NetworkInterfaceInfo, ProfileSummary } from '../types/decoyhive';

export default function Generator() {
  const [profiles, setProfiles] = useState<ProfileSummary[]>([]);
  const [selectedProfile, setSelectedProfile] = useState('config');
  const [interfaces, setInterfaces] = useState<NetworkInterfaceInfo[]>([]);
  const [selectedIface, setSelectedIface] = useState('');
  const [status, setStatus] = useState<GeneratorStatus | null>(null);
  const [vagrantOutput, setVagrantOutput] = useState<string | null>(null);
  const [idsRulesOutput, setIdsRulesOutput] = useState<string | null>(null);
  const [idsComposeOutput, setIdsComposeOutput] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const fetchInitial = useCallback(async () => {
    return Promise.allSettled([
      api.getProfiles(),
      api.getNetwork(),
      api.getGeneratorStatus(),
    ]);
  }, []);

  const applyInitial = useCallback((results: Awaited<ReturnType<typeof fetchInitial>>) => {
    const [profilesRes, networkRes, statusRes] = results;
    setError(null);

    if (profilesRes.status === 'fulfilled') {
      setProfiles(profilesRes.value.profiles);
    }
    if (networkRes.status === 'fulfilled') {
      const ipv4Ifaces = networkRes.value.interfaces.filter((i) => i.has_ipv4);
      setInterfaces(ipv4Ifaces);
      if (ipv4Ifaces.length > 0) {
        setSelectedIface((prev) => prev || ipv4Ifaces[0].name);
      }
    }
    if (statusRes.status === 'fulfilled') {
      setStatus(statusRes.value);
      if (statusRes.value.vagrantfile_preview) {
        setVagrantOutput(statusRes.value.vagrantfile_preview);
      }
      if (statusRes.value.snort_rules_preview) {
        setIdsRulesOutput(statusRes.value.snort_rules_preview);
      }
    }
  }, []);

  const loadInitial = useCallback(async () => {
    const results = await fetchInitial();
    applyInitial(results);
  }, [applyInitial, fetchInitial]);

  useEffect(() => {
    let active = true;
    void fetchInitial().then((results) => {
      if (active) applyInitial(results);
    });
    return () => {
      active = false;
    };
  }, [applyInitial, fetchInitial]);

  const handleGenerateVagrant = async () => {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.generateVagrant(selectedProfile);
      setVagrantOutput(res.vagrantfile);
      setNotice(`Generated Vagrantfile from profile "${res.profile_id}".`);
      await loadInitial();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'Vagrantfile generation failed');
    } finally {
      setBusy(false);
    }
  };

  const handleGenerateIds = async () => {
    if (!selectedIface) {
      setError('Select a network interface with an IPv4 address.');
      return;
    }
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.generateIds(selectedIface);
      setIdsRulesOutput(res.local_rules_preview);
      setIdsComposeOutput(res.docker_compose_preview);
      setNotice(`Generated Snort IDS rules and docker-compose.yml for ${res.interface} (${res.ip_address}).`);
      await loadInitial();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'IDS generation failed');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Decoy & Snort IDS Generator</h1>
          <p className="page-subtitle">
            Generate spoofed Vagrant VM configs and Snort IDS rules from your captured system profiles.
          </p>
        </div>
      </div>

      {error && <div className="alert-banner alert-error">{error}</div>}
      {notice && <div className="alert-banner alert-success">{notice}</div>}

      <div className="grid-2">
        <section className="card">
          <h2 className="section-title">Vagrant Honeypot VM</h2>
          <div className="form-row">
            <label htmlFor="vagrant-profile">Source Profile:</label>
            <select
              id="vagrant-profile"
              value={selectedProfile}
              onChange={(e) => setSelectedProfile(e.target.value)}
            >
              {profiles.length === 0 && <option value="config">config</option>}
              {profiles.map((p) => (
                <option key={p.profile_id} value={p.profile_id}>
                  {p.profile_id}
                </option>
              ))}
            </select>
            <button className="btn btn-primary" onClick={() => void handleGenerateVagrant()} disabled={busy}>
              Generate Vagrantfile
            </button>
          </div>
          <p className="kpi-meta" style={{ marginBottom: '0.65rem' }}>
            Target path: <code>{status?.vagrantfile_path ?? 'backend/generator/Vagrantfile'}</code>
          </p>
          <pre className="code-block">{vagrantOutput ?? 'No Vagrantfile generated yet.'}</pre>
        </section>

        <section className="card">
          <h2 className="section-title">Snort IDS Configuration</h2>
          <div className="form-row">
            <label htmlFor="ids-iface">Interface:</label>
            <select
              id="ids-iface"
              value={selectedIface}
              onChange={(e) => setSelectedIface(e.target.value)}
            >
              {interfaces.map((iface) => (
                <option key={iface.name} value={iface.name}>
                  {iface.name} ({iface.ipv4})
                </option>
              ))}
            </select>
            <button className="btn btn-primary" onClick={() => void handleGenerateIds()} disabled={busy}>
              Generate Snort Config
            </button>
          </div>
          <p className="kpi-meta" style={{ marginBottom: '0.65rem' }}>
            Rules path: <code>{status?.snort_rules_path ?? 'backend/generator/snort_config/local.rules'}</code>
          </p>
          <pre className="code-block">{idsRulesOutput ?? 'No Snort rules generated yet.'}</pre>
          {idsComposeOutput && (
            <div style={{ marginTop: '0.85rem' }}>
              <h3 className="card-title">Generated docker-compose.yml</h3>
              <pre className="code-block">{idsComposeOutput}</pre>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
