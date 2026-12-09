export interface ServiceEntry {
  port: number;
  service: string;
  pid: number;
  process_name: string;
}

export interface NetworkSnapshot {
  ip_address?: string;
  routing_table?: string;
  dns_servers?: string;
  firewall_rules?: string;
}

export interface HardwareInfo {
  cpu?: {
    model?: string;
    architecture?: string;
    cores?: number;
    threads?: number;
    frequency?: string;
  };
  memory?: {
    total?: string;
    available?: string;
  };
  disk?: {
    total?: string;
    partitions?: Array<{
      device: string;
      mountpoint: string;
      fstype: string;
      total_size: string;
    }>;
  };
  network_interfaces?: Array<{
    name: string;
    ip: string;
    mac: string;
  }>;
}

export interface OsInfo {
  os?: string;
  release?: string;
  version?: string;
  architecture?: string;
  detected_distro?: string;
}

export interface SystemProfile {
  generated_at?: string;
  services?: ServiceEntry[];
  network?: NetworkSnapshot;
  users?: {
    users?: string;
    groups?: string;
    sudoers?: string;
  };
  software?: unknown;
  hardware?: HardwareInfo;
  os?: OsInfo;
  env_vars?: { system_env?: Record<string, string> };
  cron_jobs?: { cron_jobs?: string | string[] };
}

export interface ProfileSummary {
  profile_id: string;
  filename: string;
  size_bytes: number;
  modified_at: string;
}

export interface AnalyzerSettings {
  export_config_directory: string;
  output_directory: string;
  log_file: string;
  logs_directory: string;
  log_level: 'DEBUG' | 'INFO' | 'WARNING' | 'ERROR' | 'CRITICAL';
  enable_service_monitoring: boolean;
  enable_network_monitoring: boolean;
  enable_user_monitoring: boolean;
  enable_software_monitoring: boolean;
  default_interface?: string | null;
}

export interface NetworkInterfaceInfo {
  name: string;
  ipv4: string | null;
  has_ipv4: boolean;
}

export interface SnortAlert {
  line: number;
  timestamp: string | null;
  sid: string | null;
  signature: string;
  source_ip: string;
  source_port: number | null;
  dest_ip: string;
  dest_port: number | null;
  raw: string;
}

export interface LogEntry {
  line: number;
  source: string;
  timestamp: string | null;
  level: string;
  logger: string;
  message: string;
  trace_id: string | null;
}

export interface GeneratorStatus {
  vagrantfile_exists: boolean;
  vagrantfile_path: string;
  vagrantfile_preview: string | null;
  docker_honeypot_exists: boolean;
  docker_honeypot_path: string;
  docker_honeypot_preview: string | null;
  snort_rules_exists: boolean;
  snort_rules_path: string;
  snort_rules_preview: string | null;
  ids_compose_exists: boolean;
  ids_compose_path: string;
}

export interface LifecycleStatus {
  host_os: string;
  firewall_driver: string;
  api_key_required: boolean;
  frontend_dist_ready: boolean;
  tools: {
    docker: boolean;
    vagrant: boolean;
    virtualbox: boolean;
  };
  observability: {
    running_services: string[];
    healthy: boolean;
  };
  docker_honeypot: string;
  vagrant_vm: string;
  snort_ids: string;
}
