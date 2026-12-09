import { useEffect, useState } from 'react';
import { api } from '../api/client';
import type { AnalyzerSettings } from '../types/decoyhive';

export default function Settings() {
  const [settings, setSettings] = useState<AnalyzerSettings | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void api
      .getSettings()
      .then((res) => setSettings(res.settings))
      .catch((e) => setError(e instanceof Error ? e.message : 'Failed to load settings'));
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!settings) return;
    setBusy(true);
    setNotice(null);
    setError(null);
    try {
      const res = await api.updateSettings(settings);
      setSettings(res.settings);
      setNotice('Settings saved to backend/analyzer/settings.json.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to save settings');
    } finally {
      setBusy(false);
    }
  };

  if (!settings) {
    return (
      <div>
        <div className="page-header">
          <h1>Settings</h1>
        </div>
        {error ? <div className="alert-banner alert-error">{error}</div> : <p>Loading settings...</p>}
      </div>
    );
  }

  const toggleField = (
    key:
      | 'enable_service_monitoring'
      | 'enable_network_monitoring'
      | 'enable_user_monitoring'
      | 'enable_software_monitoring',
    label: string,
  ) => (
    <div className="toggle-row" key={key}>
      <label htmlFor={key}>{label}</label>
      <input
        id={key}
        type="checkbox"
        checked={Boolean(settings[key])}
        onChange={(e) => setSettings({ ...settings, [key]: e.target.checked })}
      />
    </div>
  );

  return (
    <div>
      <div className="page-header">
        <div>
          <h1>Settings</h1>
          <p className="page-subtitle">Configure analyzer monitoring modules, log verbosity, and paths.</p>
        </div>
      </div>

      {error && <div className="alert-banner alert-error">{error}</div>}
      {notice && <div className="alert-banner alert-success">{notice}</div>}

      <form className="card" onSubmit={(e) => void handleSave(e)} style={{ maxWidth: 680 }}>
        <h2 className="section-title">Monitoring Modules</h2>
        {toggleField('enable_service_monitoring', 'Service & Port Monitoring')}
        {toggleField('enable_network_monitoring', 'Network & Firewall Monitoring')}
        {toggleField('enable_user_monitoring', 'User & Group Monitoring')}
        {toggleField('enable_software_monitoring', 'Installed Software Filtering')}

        <div className="form-row" style={{ marginTop: '1rem' }}>
          <label htmlFor="log_level">Log Level:</label>
          <select
            id="log_level"
            value={settings.log_level}
            onChange={(e) =>
              setSettings({
                ...settings,
                log_level: e.target.value as AnalyzerSettings['log_level'],
              })
            }
          >
            <option value="DEBUG">DEBUG</option>
            <option value="INFO">INFO</option>
            <option value="WARNING">WARNING</option>
            <option value="ERROR">ERROR</option>
            <option value="CRITICAL">CRITICAL</option>
          </select>

          <label htmlFor="default_interface">Default IDS Interface:</label>
          <input
            id="default_interface"
            type="text"
            placeholder="e.g. wlan0 or eth0"
            value={settings.default_interface ?? ''}
            onChange={(e) => setSettings({ ...settings, default_interface: e.target.value || null })}
          />
        </div>

        <div className="form-row">
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? 'Saving...' : 'Save Settings'}
          </button>
        </div>
      </form>
    </div>
  );
}
