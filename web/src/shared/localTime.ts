// Browser-local time for Plotly. Plotly has no timezone setting: epoch numbers and ISO strings ending in
// Z (or an offset) are drawn as UTC. Both consoles pass every figure through localizeFigure() in their
// PlotlyChart wrapper, which rewrites timestamps into the browser's local wall-clock time
// ("YYYY-MM-DD HH:mm:ss.sss", no zone), so axes, hovers and ranges read in the operator's own time.
// Shared UI: byte-identical in ANTEX and ARTREKHA (web/src/shared/).

const ISO_ZONED = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})$/;
const pad = (n: number, w = 2) => String(n).padStart(w, "0");

export function localPlotlyTime(v: number | string | Date): string {
  const d = v instanceof Date ? v : new Date(v);
  if (Number.isNaN(d.getTime())) return String(v);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`;
}

export const browserTimeZone = (): string => {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || "local time"; } catch { return "local time"; }
};

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => !!v && typeof v === "object" && !Array.isArray(v);

// One value on a date axis (numbers are epoch ms), or an ISO string with a zone on any axis.
function conv(v: unknown, dateAxis: boolean): unknown {
  if (typeof v === "string") return ISO_ZONED.test(v) || (dateAxis && /^\d{4}-\d{2}-\d{2}T/.test(v) && v.endsWith("Z")) ? localPlotlyTime(v) : v;
  if (typeof v === "number" && dateAxis && Number.isFinite(v) && v > 1e11) return localPlotlyTime(v);
  if (v instanceof Date) return localPlotlyTime(v);
  return v;
}
const convArr = (a: unknown, dateAxis: boolean) => (Array.isArray(a) ? a.map((x) => (Array.isArray(x) ? x.map((y) => conv(y, dateAxis)) : conv(x, dateAxis))) : conv(a, dateAxis));

const axisKey = (id: string | undefined, letter: "x" | "y") => {
  const n = (id ?? letter).slice(1);
  return `${letter}axis${n}`;
};

export function localizeFigure<D, L>(data: D[], layout: L): { data: D[]; layout: L } {
  const lay = (layout ?? {}) as Obj;
  const dateAxes = new Set(Object.keys(lay).filter((k) => /^[xy]axis\d*$/.test(k) && isObj(lay[k]) && (lay[k] as Obj).type === "date"));
  const outData = data.map((t0) => {
    const t = t0 as unknown as Obj;
    if (!isObj(t)) return t0;
    const xDate = dateAxes.has(axisKey(t.xaxis as string | undefined, "x"));
    const yDate = dateAxes.has(axisKey(t.yaxis as string | undefined, "y"));
    const next: Obj = { ...t };
    const barBase = t.type === "bar" && t.base !== undefined;
    const horizontal = t.orientation === "h";
    // Gantt-style bars: `base` is the start time and the value array is a duration in ms: convert the base only.
    if (barBase) next.base = convArr(t.base, horizontal ? xDate : yDate);
    if ("x" in t && !(barBase && horizontal)) next.x = convArr(t.x, xDate);
    if ("y" in t && !(barBase && !horizontal)) next.y = convArr(t.y, yDate);
    return next as unknown as D;
  });
  const outLayout: Obj = { ...lay };
  for (const k of dateAxes) {
    const ax = lay[k] as Obj;
    if (Array.isArray(ax.range)) outLayout[k] = { ...ax, range: ax.range.map((v) => conv(v, true)) };
  }
  const refDate = (ref: unknown, letter: "x" | "y") => {
    const r = typeof ref === "string" ? ref.replace(/ domain$/, "") : letter;
    return r !== "paper" && dateAxes.has(axisKey(r, letter));
  };
  if (Array.isArray(lay.shapes)) outLayout.shapes = (lay.shapes as Obj[]).map((s) => ({ ...s, ...(refDate(s.xref, "x") ? { x0: conv(s.x0, true), x1: conv(s.x1, true) } : {}), ...(refDate(s.yref, "y") ? { y0: conv(s.y0, true), y1: conv(s.y1, true) } : {}) }));
  if (Array.isArray(lay.annotations)) outLayout.annotations = (lay.annotations as Obj[]).map((a) => ({ ...a, ...(refDate(a.xref, "x") ? { x: conv(a.x, true) } : {}), ...(refDate(a.yref, "y") ? { y: conv(a.y, true) } : {}) }));
  return { data: outData, layout: outLayout as L };
}
