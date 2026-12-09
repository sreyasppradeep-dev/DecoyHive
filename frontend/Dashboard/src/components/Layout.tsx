import type { ReactNode } from 'react';
import { NavLink } from 'react-router-dom';

const GRAFANA_URL = import.meta.env.VITE_GRAFANA_URL ?? 'http://localhost:3000';
const PROMETHEUS_URL = import.meta.env.VITE_PROMETHEUS_URL ?? 'http://localhost:9090';

const navItems = [
  { to: '/', label: 'Overview', end: true },
  { to: '/analysis', label: 'System Analysis', end: false },
  { to: '/generator', label: 'Decoy & IDS', end: false },
  { to: '/logs', label: 'Alerts & Logs', end: false },
  { to: '/settings', label: 'Settings', end: false },
];

export function Layout({ children }: { children: ReactNode }) {
  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-title">DecoyHive</span>
          <span className="brand-sub">Honeypot Control Plane</span>
        </div>

        <nav className="nav-list" aria-label="Main navigation">
          {navItems.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.end}
              className={({ isActive }) => `nav-link${isActive ? ' active' : ''}`}
            >
              {item.label}
            </NavLink>
          ))}
        </nav>

        <div className="stack-links">
          <div className="stack-links-title">Observability Stack</div>
          <a href={`${GRAFANA_URL}/d/decoyhive-overview`} target="_blank" rel="noreferrer">
            Grafana Security Overview ↗
          </a>
          <a href={`${GRAFANA_URL}/d/decoyhive-infra`} target="_blank" rel="noreferrer">
            Grafana Infra Metrics ↗
          </a>
          <a href={`${GRAFANA_URL}/d/decoyhive-api-traces`} target="_blank" rel="noreferrer">
            Grafana API & Traces ↗
          </a>
          <a href={PROMETHEUS_URL} target="_blank" rel="noreferrer">
            Prometheus TSDB ↗
          </a>
          <a href="/metrics" target="_blank" rel="noreferrer">
            Raw /metrics Endpoint ↗
          </a>
        </div>
      </aside>

      <main className="main-content">{children}</main>
    </div>
  );
}
