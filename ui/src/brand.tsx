export function Mark({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 48 48" aria-hidden="true" style={{ flex: "none" }}>
      {/* edge · inspection · origin. Layout unchanged; the origin keeps the
          warm note because it is the thing being protected. */}
      <path d="M24 4.5 44 13.5 24 22.5 4 13.5z" fill="var(--navy)" />
      <path d="M24 26.2 44 17.2v6.1L24 32.3 4 23.3v-6.1z" fill="var(--accent)" />
      <path d="M24 36 44 27v6.1L24 42.1 4 33.1V27z" fill="#E0A23C" />
    </svg>
  );
}

export function Lockup({ size = 30 }: { size?: number }) {
  return (
    <>
      <span style={{ display: "flex" }}><Mark size={size} /></span>
      <span>
        <span className="wm">RPM Improved</span>
        <span className="sb" style={{ display: "block" }}>reverse proxy manager improved</span>
      </span>
    </>
  );
}
