import { useId } from "react";

/**
 * Exveron mark — a reticle "X": four crosshair arms around a center node, in the
 * dark brand ink on the teal→blue gradient tile. Reads as targeting/recon (red
 * team) and as the X of e(X)veron. Self-contained SVG, so it also works as a
 * favicon and scales cleanly from 24px to the hero size.
 */
export default function Logo({ size = 32, className = "" }: { size?: number; className?: string }) {
  const gid = useId();
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 48 48"
      className={className}
      role="img"
      aria-label="Exveron"
    >
      <defs>
        <linearGradient id={gid} x1="2" y1="2" x2="46" y2="46" gradientUnits="userSpaceOnUse">
          <stop offset="0" stopColor="#34e0cb" />
          <stop offset="1" stopColor="#56b6ff" />
        </linearGradient>
      </defs>
      <rect x="0" y="0" width="48" height="48" rx="12" fill={`url(#${gid})`} />
      {/* subtle inner ring */}
      <circle cx="24" cy="24" r="12.5" fill="none" stroke="#042c28" strokeOpacity="0.28" strokeWidth="1.6" />
      {/* crosshair arms (diagonal = X) */}
      <g stroke="#042c28" strokeWidth="4.3" strokeLinecap="round">
        <path d="M13.5 13.5 L20.3 20.3" />
        <path d="M34.5 13.5 L27.7 20.3" />
        <path d="M13.5 34.5 L20.3 27.7" />
        <path d="M34.5 34.5 L27.7 27.7" />
      </g>
      {/* center node */}
      <path d="M24 20.1 L27.9 24 L24 27.9 L20.1 24 Z" fill="#042c28" />
    </svg>
  );
}
