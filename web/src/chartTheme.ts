// Plotly cannot resolve CSS variables, so chart colours are read from the red Obsidian Command tokens
// (styles.css :root) at render time. Nothing here hard-codes a colour except the last-resort fallbacks.
const FALLBACK: Record<string, string> = {
  "--accent-primary": "#dc2626",
  "--accent-primary-soft": "#fca5a5",
  "--accent-amber": "#f59e0b",
  "--accent-amber-soft": "#ffc174",
  "--accent-cyan": "#06b6d4",
  "--accent-cyan-bright": "#4cd7f6",
  "--accent-emerald": "#10b981",
  "--accent-emerald-bright": "#56e5a9",
  "--accent-red": "#ef4444",
  "--accent-red-bright": "#ffb4ab",
  "--text-primary": "#e2e2e9",
  "--text-secondary": "#a8b3c4",
  "--text-muted": "#768396",
  "--border-subtle": "#2d2529",
  "--border-strong": "#3b3036",
  "--bg-canvas": "#0d0a0c",
  "--bg-panel": "#141014",
  "--bg-elevated": "#1c171b"
};

export function tok(name: string): string {
  if (typeof document !== "undefined") {
    const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
    if (v) return v;
  }
  return FALLBACK[name] ?? "#888888";
}

// "#rrggbb" + alpha -> rgba(). Non-hex values are returned unchanged.
export function alpha(color: string, a: number): string {
  const m = /^#([0-9a-f]{6})$/i.exec(color.trim());
  if (!m) return color;
  const n = Number.parseInt(m[1], 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
}

export interface ChartTheme {
  primary: string;
  primarySoft: string;
  amber: string;
  amberSoft: string;
  cyan: string;
  cyanBright: string;
  emerald: string;
  emeraldBright: string;
  red: string;
  redBright: string;
  text: string;
  textSecondary: string;
  muted: string;
  grid: string;
  border: string;
  canvas: string;
  panel: string;
  elevated: string;
  // Categorical cycle for models / cells / categories: red first, then the status accents.
  series: string[];
}

export function chartTheme(): ChartTheme {
  const t: ChartTheme = {
    primary: tok("--accent-primary"),
    primarySoft: tok("--accent-primary-soft"),
    amber: tok("--accent-amber"),
    amberSoft: tok("--accent-amber-soft"),
    cyan: tok("--accent-cyan"),
    cyanBright: tok("--accent-cyan-bright"),
    emerald: tok("--accent-emerald"),
    emeraldBright: tok("--accent-emerald-bright"),
    red: tok("--accent-red"),
    redBright: tok("--accent-red-bright"),
    text: tok("--text-primary"),
    textSecondary: tok("--text-secondary"),
    muted: tok("--text-muted"),
    grid: "",
    border: tok("--border-strong"),
    canvas: tok("--bg-canvas"),
    panel: tok("--bg-panel"),
    elevated: tok("--bg-elevated"),
    series: []
  };
  t.grid = alpha(t.border, 0.55);
  t.series = [t.primary, t.amber, t.cyan, t.emerald, t.primarySoft, t.amberSoft, t.cyanBright, t.emeraldBright, t.redBright, t.muted];
  return t;
}

export function seriesColor(theme: ChartTheme, index: number): string {
  return theme.series[index % theme.series.length];
}

// Axis defaults shared by every drill-down chart.
export function axisStyle(theme: ChartTheme): Record<string, unknown> {
  return { gridcolor: theme.grid, zerolinecolor: theme.border, linecolor: theme.border, tickfont: { color: theme.textSecondary, size: 11 } };
}

// Plotly parses date strings without a time zone, so pass local wall-clock time to show local hours.
export function localStamp(ms: number): string {
  const d = new Date(ms);
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

export const HOUR_MS = 3_600_000;
export const hourStart = (ms: number) => Math.floor(ms / HOUR_MS) * HOUR_MS;
export const fmtHour = (ms: number) => new Date(ms).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
