import type {
  AnalyzerSettings,
  GeneratorStatus,
  LifecycleStatus,
  LogEntry,
  NetworkInterfaceInfo,
  NetworkSnapshot,
  ProfileSummary,
  SnortAlert,
  SystemProfile,
} from '../types/decoyhive';

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '/api';

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const apiKey = typeof window !== 'undefined' ? window.localStorage.getItem('decoyhive_api_key') : null;
  const res = await fetch(`${API_BASE}${path}`, {
    headers: {
      'Content-Type': 'application/json',
      ...(apiKey ? { 'X-API-Key': apiKey } : {}),
      ...(init?.headers ?? {}),
    },
    ...init,
  });

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const errBody = (await res.json()) as { detail?: string };
      if (errBody.detail) detail = errBody.detail;
    } catch {
      // ignore non-JSON errors
    }
    throw new Error(detail);
  }
  return (await res.json()) as T;
}

export const api = {
  health: () => request<{ status: string }>('/health'),
  ready: () => request<{ status: string }>('/ready'),

  getLatestProfile: () =>
    request<{ profile_id: string; profile: SystemProfile }>('/analyze/latest'),
  getProfiles: () => request<{ profiles: ProfileSummary[] }>('/analyze/profiles'),
  getProfile: (profileId: string) =>
    request<{ profile_id: string; profile: SystemProfile }>(`/analyze/${encodeURIComponent(profileId)}`),
  runAnalysis: (profileId?: string) =>
    request<{ message: string; profile_id: string; profile: SystemProfile }>('/analyze', {
      method: 'POST',
      body: JSON.stringify(profileId ? { profile_id: profileId } : {}),
    }),
  deleteProfile: (profileId: string) =>
    request<{ message: string }>(`/analyze/${encodeURIComponent(profileId)}`, {
      method: 'DELETE',
    }),

  getSettings: () => request<{ settings: AnalyzerSettings }>('/settings'),
  updateSettings: (updates: Partial<AnalyzerSettings>) =>
    request<{ message: string; settings: AnalyzerSettings }>('/settings', {
      method: 'PUT',
      body: JSON.stringify(updates),
    }),

  getNetwork: () =>
    request<{
      interfaces: NetworkInterfaceInfo[];
      analyzed_network: NetworkSnapshot | null;
      active_redirects: string[];
    }>('/network'),

  getAlerts: (limit = 100) =>
    request<{
      total_alerts: number;
      unique_attackers: string[];
      active_redirects: string[];
      alerts: SnortAlert[];
    }>(`/alerts?limit=${limit}`),

  getLogs: (level?: string, limit = 200) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (level && level !== 'ALL') params.set('level', level);
    return request<{ total: number; entries: LogEntry[] }>(`/logs?${params.toString()}`);
  },

  getGeneratorStatus: () => request<GeneratorStatus>('/generate/status'),
  generateVagrant: (profileId = 'config') =>
    request<{ message: string; profile_id: string; path: string | null; vagrantfile: string }>(
      '/generate/vagrant',
      {
        method: 'POST',
        body: JSON.stringify({ profile_id: profileId, write_file: true }),
      },
    ),
  generateDocker: (profileId = 'config') =>
    request<{
      message: string;
      profile_id: string;
      distro: string;
      base_image: string;
      dockerfile_preview: string;
      docker_compose_preview: string;
    }>('/generate/docker', {
      method: 'POST',
      body: JSON.stringify({ profile_id: profileId, write_file: true }),
    }),
  generateIds: (iface: string) =>
    request<{
      message: string;
      interface: string;
      ip_address: string;
      local_rules_preview: string;
      docker_compose_preview: string;
    }>('/generate/ids', {
      method: 'POST',
      body: JSON.stringify({ interface: iface }),
    }),

  getLifecycleStatus: () => request<LifecycleStatus>('/lifecycle/status'),
  deployDecoy: (mode: 'auto' | 'docker' | 'vagrant' = 'auto', profileId = 'config', withIds = false, iface?: string) =>
    request<{ message: string; decoy: { mode: string; executed: boolean } }>('/lifecycle/deploy', {
      method: 'POST',
      body: JSON.stringify({ mode, profile_id: profileId, execute: true, with_ids: withIds, interface: iface ?? null }),
    }),
  stopDecoy: (mode: 'all' | 'docker' | 'vagrant' = 'all', withIds = false) =>
    request<{ message: string; stopped: string[] }>('/lifecycle/stop', {
      method: 'POST',
      body: JSON.stringify({ mode, with_ids: withIds }),
    }),
  startIds: (iface?: string) =>
    request<{ message: string; interface: string; ip_address: string }>('/lifecycle/ids/start', {
      method: 'POST',
      body: JSON.stringify({ interface: iface ?? null, execute: true }),
    }),
  stopIds: () =>
    request<{ message: string; stopped: boolean }>('/lifecycle/ids/stop', {
      method: 'POST',
    }),
};
