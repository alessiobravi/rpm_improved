/* Navigation icons.
 *
 * These were unicode glyphs — ◆ ▣ ⊘ ⇥ ⚡ ⌸ — which is why they rendered
 * grey, at inconsistent weights, and why "Attacks" turned into a colour
 * emoji on some systems while "Audit log" fell back to a box on others.
 * A glyph takes whatever the font gives it; an SVG is drawn.
 *
 * One 16px grid, one stroke weight, so they read as a set.
 */
const P: Record<string, JSX.Element> = {
  statistics: <><path d="M2.4 13.4h11.2" /><rect x="3.4" y="8" width="2.6" height="4" rx="0.7" /><rect x="7" y="4.6" width="2.6" height="7.4" rx="0.7" /><rect x="10.6" y="6.6" width="2.6" height="5.4" rx="0.7" /></>,
  dashboard: <><rect x="2.2" y="2.2" width="5" height="5" rx="1" /><rect x="8.8" y="2.2" width="5" height="5" rx="1" /><rect x="2.2" y="8.8" width="5" height="5" rx="1" /><rect x="8.8" y="8.8" width="5" height="5" rx="1" /></>,
  hosts: <><rect x="2" y="2.6" width="12" height="4.2" rx="1.2" /><rect x="2" y="9.2" width="12" height="4.2" rx="1.2" /><path d="M4.4 4.7v.1" /><path d="M4.4 11.3v.1" /></>,
  certificates: <><circle cx="8" cy="6.2" r="3.8" /><path d="M5.6 9.4 4.8 14l3.2-1.6L11.2 14l-.8-4.6" /></>,
  access: <><circle cx="5.6" cy="8" r="2.9" /><path d="M8.5 8H14" /><path d="M11.6 8v2.4" /><path d="M13.4 8v1.8" /></>,
  redirects: <><path d="M2.4 5.2h7.3a3 3 0 0 1 0 6H5.4" /><path d="M7.4 9.2 5 11.2l2.4 2" /></>,
  streams: <><path d="M2.4 5.4h11.2" /><path d="M11.2 3.2l2.4 2.2-2.4 2.2" /><path d="M13.6 10.6H2.4" /><path d="M4.8 8.4 2.4 10.6l2.4 2.2" /></>,
  cache: <><ellipse cx="8" cy="4" rx="5.4" ry="2.1" /><path d="M2.6 4v8c0 1.2 2.4 2.1 5.4 2.1s5.4-.9 5.4-2.1V4" /><path d="M2.6 8.2c0 1.2 2.4 2.1 5.4 2.1s5.4-.9 5.4-2.1" /></>,
  profiles: <path d="M8 1.9 13.4 4v4c0 3-2.3 5.1-5.4 6.1C4.9 13.1 2.6 11 2.6 8V4z" />,
  attacks: <path d="M8.8 1.8 3.4 8.6h3.6l-.6 5.6 5.4-6.8H8.2z" />,
  exceptions: <><path d="M8 1.9 13.4 4v4c0 3-2.3 5.1-5.4 6.1C4.9 13.1 2.6 11 2.6 8V4z" /><path d="M5.8 8.2h4.4" /></>,
  crowdsec: <><circle cx="5.4" cy="5.6" r="2.1" /><circle cx="11" cy="8.6" r="1.8" /><path d="M2.2 13.2c.3-2 1.6-3.1 3.2-3.1s2.9 1.1 3.2 3.1" /><path d="M9.2 13.2c.2-1.2 1-1.9 1.8-1.9s1.6.7 1.8 1.9" /></>,
  unblock: <><path d="M3.4 14V2.6h9.2l-2 3.2 2 3.2H3.4" /></>,
  backups: <><path d="M2.3 4.4h11.4v3.1H2.3z" /><path d="M3.3 7.5v5.1h9.4V7.5" /><path d="M6.5 10h3" /></>,
  live: <><circle cx="8" cy="8" r="2.1" /><path d="M4.2 11.8a5.4 5.4 0 0 1 0-7.6" /><path d="M11.8 4.2a5.4 5.4 0 0 1 0 7.6" /><path d="M1.9 14.1a9.4 9.4 0 0 1 0-12.2" /><path d="M14.1 1.9a9.4 9.4 0 0 1 0 12.2" /></>,
  lists: <><path d="M2.4 4.2h11.2" /><path d="M2.4 8h11.2" /><path d="M2.4 11.8h7" />
    <circle cx="12.4" cy="11.8" r="2.6" /><path d="M10.9 13.3 13.9 10.3" /></>,
  geoip: <><circle cx="8" cy="8" r="6.3" /><path d="M1.7 8h12.6" />
    <path d="M8 1.7a9.5 9.5 0 0 1 0 12.6a9.5 9.5 0 0 1 0-12.6" /></>,
  alerts: <><path d="M8 1.9a4.2 4.2 0 0 0-4.2 4.2c0 3.4-1.4 4.6-1.4 4.6h11.2s-1.4-1.2-1.4-4.6A4.2 4.2 0 0 0 8 1.9z" /><path d="M6.7 13.2a1.5 1.5 0 0 0 2.6 0" /></>,
  profile: <><circle cx="8" cy="5.4" r="2.8" /><path d="M2.6 13.6c.5-3 2.6-4.6 5.4-4.6s4.9 1.6 5.4 4.6" /></>,
  settings: <><path d="M2.4 4.6h11.2" /><path d="M2.4 11.4h11.2" /><circle cx="6" cy="4.6" r="1.7" /><circle cx="10.4" cy="11.4" r="1.7" /></>,
  fleet: <><rect x="2.2" y="2.4" width="11.6" height="4" rx="1.1" /><rect x="2.2" y="9.6" width="11.6" height="4" rx="1.1" /><path d="M8 6.4v3.2" /></>,
  uptime: <><circle cx="8" cy="8" r="6" /><path d="M8 4.6V8l2.4 1.6" /></>,
  revisions: <><path d="M2.6 4.4h10.8" /><path d="M2.6 8h10.8" /><path d="M2.6 11.6h7" /></>,
  audit: <><path d="M3.6 2.4h6l3 3v8.2h-9z" /><path d="M9.4 2.4v3.2h3" /><path d="M5.6 9h4.8" /><path d="M5.6 11.4h3.2" /></>,
  // Two figures: the second half-drawn, because a tenant's users are a
  // set that grows.
  users: <><circle cx="6.1" cy="5.4" r="2.5" /><path d="M1.9 13.4c0-2.4 1.9-4 4.2-4s4.2 1.6 4.2 4" /><path d="M11 3.3a2.3 2.3 0 0 1 0 4.4" /><path d="M12.2 9.8c1.2.5 1.9 1.8 1.9 3.6" /></>,
  // Separate buildings on one plot: distinct, side by side, not nested.
  tenants: <><path d="M2.2 13.6V6.1l3.6-2.5 3.6 2.5v7.5" /><path d="M9.4 13.6V8.2l2.2-1.5 2.2 1.5v5.4" /><path d="M4.6 13.6v-2.5h2.4v2.5" /><path d="M11 13.6v-1.8h1.2v1.8" /></>,
  about: <><circle cx="8" cy="8" r="6" /><path d="M8 7.3v4" /><path d="M8 4.9v.1" /></>,
};

export function NavIcon({ name }: { name: string }) {
  const d = P[name];
  if (!d) return <span className="ic" aria-hidden="true" />;
  return (
    <svg className="ic" viewBox="0 0 16 16" fill="none" stroke="currentColor"
      strokeWidth="1.55" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      {d}
    </svg>
  );
}
