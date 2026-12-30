import type { ReactNode } from "react";
import { X } from "lucide-react";
import { hrefWith, links, type RouteParams } from "../route";

// Entity mentions are real links (#hash routes): they work with middle-click, copy-link and Back.
export function CellLink({ id }: { id: string }) {
  return <a className="entity-link mono" href={links.cell(id)}>{id}</a>;
}
export function PolicyLink({ hash }: { hash: string }) {
  return <a className="entity-link mono" href={links.policy(hash)} title={`policy ${hash}`}>{hash.slice(0, 12)}</a>;
}
export function UserLink({ name }: { name: string }) {
  return <a className="entity-link" href={links.user(name)}>{name}</a>;
}
export function CommitLink({ sha }: { sha: string }) {
  return <a className="entity-link mono" href={links.commit(sha)} title={sha}>{sha.slice(0, 7)}</a>;
}
export function HostLink({ host }: { host: string }) {
  return <a className="entity-link mono" href={links.host(host)} title={`asset ${host}`}>{host}</a>;
}
export function ModelLink({ model }: { model: string }) {
  return <a className="entity-link mono" href={links.model(model)} title={`model ${model}`}>{model}</a>;
}
// A filter chip's data: each chip is a link that drops only its own parameter.
export function chipsFor(view: string, params: RouteParams, defs: Array<{ key: string; label: string | undefined }>): Chip[] {
  return defs
    .filter((d) => params[d.key] && d.label)
    .map((d) => ({ key: d.key, label: d.label as string, removeHref: hrefWith(view, params, { [d.key]: undefined }) }));
}
// A clickable tile (a link, so it works with middle-click and Back).
export function TileLink({ href, children, active, title }: { href: string; children: ReactNode; active?: boolean; title?: string }) {
  return <a className={`mini-tile ${active ? "mini-active" : ""}`} href={href} title={title} aria-current={active ? "true" : undefined}>{children}</a>;
}
export function HashLink({ to, children, className }: { to: string; children: ReactNode; className?: string }) {
  return <a className={className ?? "entity-link"} href={to}>{children}</a>;
}

// Headline + sub-line, the same look as the Fleet home.
export function Headline({ main, sub }: { main: ReactNode; sub?: ReactNode }) {
  return (
    <div className="home-headline">
      <div className="headline-main">{main}</div>
      {sub && <div className="headline-sub">{sub}</div>}
    </div>
  );
}

export type Tone = "emerald" | "amber" | "red" | "cyan" | "slate";
export function KpiTile({ label, value, caption, tone, href, active }: { label: string; value: ReactNode; caption?: ReactNode; tone?: Tone; href?: string; active?: boolean }) {
  const cls = `kpi-tile ${tone ? `tone-${tone}` : ""} ${href ? "kpi-link" : ""} ${active ? "kpi-active" : ""}`;
  const body = (
    <>
      <span className="kpi-label">{label}</span>
      <span className="kpi-value">{value}</span>
      {caption && <span className="kpi-caption">{caption}</span>}
    </>
  );
  return href ? <a className={cls} href={href} aria-current={active ? "true" : undefined}>{body}</a> : <div className={cls}>{body}</div>;
}

export interface Chip { key: string; label: string; removeHref: string }
// Active filters. Each chip is a link that drops that one parameter, so the filter lives in the hash.
export function FilterChips({ chips, clearHref }: { chips: Chip[]; clearHref?: string }) {
  if (chips.length === 0) return null;
  return (
    <div className="chip-row filter-chips" aria-label="Active filters">
      <span className="muted small">Filtered by</span>
      {chips.map((c) => (
        <a key={c.key} className="filter-chip" href={c.removeHref} title="Remove filter" aria-label={`Remove filter ${c.label}`}>
          <span>{c.label}</span><X size={11} />
        </a>
      ))}
      {chips.length > 1 && clearHref && <a className="entity-link small" href={clearHref}>Clear all</a>}
    </div>
  );
}

export function ChartLegend({ items }: { items: Array<{ label: string; color: string }> }) {
  return (
    <div className="chart-legend" aria-label="Legend">
      {items.map((i) => (
        <span key={i.label} className="legend-item"><span className="legend-swatch" style={{ background: i.color }} />{i.label}</span>
      ))}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty-row">{children}</div>;
}
