import type { DrillView } from "./HeaderBar";
import { MODULES, moduleOf } from "../modules";
import { RailFooter } from "../shared/AuthUi";

interface SideNavProps {
  view: DrillView;
  onNavigate: (view: DrillView) => void;
  pendingCandidates: number;
  footer?: string[];
}

// Modules only. Tabs live inside each module (ModuleTabs).
export function SideNav({ view, onNavigate, pendingCandidates, footer }: SideNavProps) {
  const current = moduleOf(view).id;
  return (
    <nav className="side-nav" aria-label="Modules">
      {MODULES.map((m) => {
        const Icon = m.icon;
        const active = m.id === current;
        return (
          <button
            key={m.id}
            className={`side-nav-item ${active ? "active" : ""}`}
            aria-current={active ? "page" : undefined}
            title={m.question}
            onClick={() => onNavigate(m.tabs[0].view)}
          >
            <Icon size={17} />
            <span className="side-nav-label">{m.label}</span>
            {m.id === "scope" && pendingCandidates > 0 && <span className="side-nav-badge">{pendingCandidates}</span>}
          </button>
        );
      })}
      {footer && <RailFooter lines={footer} />}
    </nav>
  );
}

export function ModuleTabs({ view, onNavigate }: { view: DrillView; onNavigate: (view: DrillView) => void }) {
  const mod = moduleOf(view);
  return (
    <div className="module-head">
      <div>
        <h1 className="module-title">{mod.label}</h1>
        <p className="module-question">{mod.question}</p>
      </div>
      {mod.tabs.length > 1 && (
        <div className="segmented" role="tablist" aria-label={`${mod.label} sections`}>
          {mod.tabs.map((t) => (
            <button key={t.view} role="tab" aria-selected={t.view === view} className={`seg-btn ${t.view === view ? "active" : ""}`} onClick={() => onNavigate(t.view)}>
              {t.label}
            </button>
          ))}
        </div>
      )}
    </div>
  );
}
