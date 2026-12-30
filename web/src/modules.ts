import { Activity, Globe, Radar, Settings2, Shield } from "lucide-react";
import type { DrillView } from "./components/HeaderBar";

// Five modules, each a short list of tabs. The side rail shows modules only;
// tabs appear inside the module. Keep each module to one job.
export interface ModuleDef {
  id: "fleet" | "scope" | "enforcement" | "channels" | "system";
  label: string;
  question: string; // the one question this module answers
  icon: typeof Activity;
  tabs: Array<{ view: DrillView; label: string }>;
}

export const MODULES: ModuleDef[] = [
  {
    id: "fleet",
    label: "Fleet",
    question: "Is every cell safe, and does anything need me?",
    icon: Activity,
    tabs: [
      { view: "fleet", label: "Activity" },
      { view: "cells", label: "Cells" },
      { view: "changes", label: "Changes" }
    ]
  },
  {
    id: "scope",
    label: "Scope",
    question: "What is approved, and what is waiting for approval?",
    icon: Radar,
    tabs: [
      { view: "lifecycle", label: "Lifecycle" },
      { view: "review", label: "Review queue" },
      { view: "opsec", label: "Operation risks" },
      { view: "gates", label: "OSINT & gates" },
      { view: "recon", label: "Recon planner" }
    ]
  },
  {
    id: "enforcement",
    label: "Enforcement",
    question: "What can this cell actually reach, and is ARTEX being steered?",
    icon: Shield,
    tabs: [
      { view: "osi", label: "Firewall" },
      { view: "decisions", label: "Decisions" },
      { view: "steering", label: "Steering" },
      { view: "egress", label: "Egress paths" },
      { view: "containers", label: "Containers" }
    ]
  },
  {
    id: "channels",
    label: "Channels",
    question: "How do agents reach models and public research?",
    icon: Globe,
    tabs: [
      { view: "argus", label: "Research rail" },
      { view: "router", label: "Policy router" },
      { view: "spend", label: "LLM spend" },
      { view: "runpod", label: "GPU inference" }
    ]
  },
  {
    id: "system",
    label: "System",
    question: "How is it built, and what happened?",
    icon: Settings2,
    tabs: [
      { view: "admin", label: "Admin & audit" },
      { view: "accounts", label: "Accounts" },
      { view: "root", label: "Architecture" }
    ]
  }
];

export function moduleOf(view: DrillView): ModuleDef {
  return MODULES.find((m) => m.tabs.some((t) => t.view === view)) ?? MODULES[0];
}

export function tabLabel(view: DrillView): string {
  return moduleOf(view).tabs.find((t) => t.view === view)?.label ?? "";
}
