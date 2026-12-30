import { useId } from "react";

// ARTREKHA brand mark: a bicorne hat worn en bataille (front-on: the two points face left and right),
// with a cockade, button and cord.
//
// Two renderings of the same hat:
//  - small (< 40px, the header tile, the sign-in card and the favicon): the silhouette in the Lucide
//    outline style (24-unit grid, round strokes, currentColor), so it stays legible at 16px;
//  - large (>= 40px): the full illustration, drawn for a light page and re-coloured for the dark
//    Obsidian Command theme (soft red to red gradient strokes, tile-coloured fills).
const HAT_FILL = "#200b0e"; // the brand tile colour, also used by the favicon

export function BicorneIcon({ size = 16, detail }: { size?: number; detail?: boolean }) {
  const full = detail ?? size >= 40;
  const uid = useId().replace(/:/g, "");
  if (!full) {
    return (
      <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth={1.8} strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        <path d="M1.9 15.6 C3.8 14.2 6 7.4 11.9 6.5 C17.9 7.4 20.1 14.2 22.1 15.6" />{/* crown */}
        <path d="M1.5 15.6 C4.4 14.5 7.3 10.2 11.9 10.1 C16.5 10.2 19.6 14.5 22.5 15.6 C17.7 17 6.3 17 1.5 15.6Z" />{/* brim */}
        <circle cx="10.6" cy="10.4" r="1.6" />{/* cockade, on the brim edge */}
        <path d="M10.2 12 L9.2 16.2" />{/* cord */}
      </svg>
    );
  }
  const g = `bg-${uid}`;
  const w = `bw-${uid}`;
  return (
    <svg width={size} height={size * (290 / 548)} viewBox="26 24 548 290" role="img" aria-label="Artrekha bicorne hat">
      <defs>
        <linearGradient id={g} x1="0%" y1="0%" x2="100%" y2="100%">
          <stop offset="0%" stopColor="#fca5a5" />
          <stop offset="50%" stopColor="#f87171" />
          <stop offset="100%" stopColor="#dc2626" />
        </linearGradient>
        <linearGradient id={w} x1="0%" y1="0%" x2="0%" y2="100%">
          <stop offset="0%" stopColor="#f87171" stopOpacity="0.06" />
          <stop offset="100%" stopColor="#f87171" stopOpacity="0.14" />
        </linearGradient>
      </defs>
      <g stroke={`url(#${g})`} strokeLinecap="round" strokeLinejoin="round" fill="none">
        {/* crown */}
        <path d="M 48 258 C 96 226, 152 64, 300 44 C 448 64, 504 226, 552 258" strokeWidth={7.5} fill={`url(#${w})`} />
        <path d="M 102 224 C 146 184, 192 84, 300 68 C 408 84, 454 184, 498 224" strokeWidth={2.5} strokeOpacity={0.5} />
        {/* brim */}
        <path d="M 38 258 C 110 232, 182 134, 300 130 C 418 134, 490 232, 562 258 C 442 292, 158 292, 38 258 Z" strokeWidth={7.5} fill={HAT_FILL} />
        <path d="M 74 263 C 178 286, 422 286, 526 263" strokeWidth={2.5} strokeOpacity={0.7} />
        {/* cord */}
        <path d="M 273 162 L 254 274 L 269 275 L 288 164 Z" strokeWidth={4} fill={HAT_FILL} />
        <line x1="280.5" y1="163" x2="261.5" y2="274.5" strokeWidth={2} strokeOpacity={0.65} />
        {/* cockade */}
        <g transform="translate(281, 165)">
          <circle cx="0" cy="0" r="24" strokeWidth={5} fill={HAT_FILL} />
          <g strokeWidth={2} strokeOpacity={0.6}>
            <line x1="0" y1="-24" x2="0" y2="-15" />
            <line x1="0" y1="15" x2="0" y2="24" />
            <line x1="-24" y1="0" x2="-15" y2="0" />
            <line x1="15" y1="0" x2="24" y2="0" />
            <line x1="-17" y1="-17" x2="-10.6" y2="-10.6" />
            <line x1="10.6" y1="10.6" x2="17" y2="17" />
            <line x1="-17" y1="17" x2="-10.6" y2="10.6" />
            <line x1="10.6" y1="-10.6" x2="17" y2="-17" />
          </g>
          <circle cx="0" cy="0" r="14.5" strokeWidth={3.2} fill={HAT_FILL} />
          <circle cx="0" cy="0" r="6.5" fill={`url(#${g})`} stroke="none" />
        </g>
        {/* cord button */}
        <circle cx="263" cy="259" r="7.5" strokeWidth={3.5} fill={HAT_FILL} />
        <circle cx="263" cy="259" r="2.5" fill={`url(#${g})`} stroke="none" />
      </g>
    </svg>
  );
}
