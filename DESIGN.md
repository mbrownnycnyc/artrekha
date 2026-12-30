# Design System: Obsidian Command (ARTREKHA red / ANTEX blue)

One design system, two consoles. **ARTREKHA** (the governed attacker fleet) is the **red** variant;
**ANTEX** (the deception platform, `../ANTEX/web`) is the **blue** variant. Structure, type scale,
hairlines, 4px corners, blueprint grid, components and status colours are identical; only the
primary accent token set (`--accent-primary`, `--accent-primary-soft`, `--accent-primary-rgb`,
`--on-primary`) and a faint tint of the obsidian surfaces differ. Red team red, blue team blue.

| Token | ARTREKHA (red) | ANTEX (blue) |
|---|---|---|
| `--accent-primary` | Signal Red `#dc2626` | Deception Blue `#3b82f6` |
| `--accent-primary-soft` | `#fca5a5` | `#93c5fd` |
| `--bg-canvas` / `--bg-panel` | warm obsidian `#0d0a0c` / `#141014` | cool obsidian `#080b11` / `#0f131b` |

**Shared layer.** `web/src/shared/` (`shared.css`, `fonts.css`, `AuthUi.tsx`) is byte-identical in both
repos: sign-in / first-admin card, header user menu, Accounts panel, description strip, rail footer
and self-hosted fonts (Inter, JetBrains Mono, Space Grotesk via @fontsource; no third-party font
requests). It uses only the tokens above. Check drift with `ANTEX/tools/Test-SharedUi.ps1`
(`-Sync` copies ANTEX's copy over ARTREKHA's). Both consoles use the same navigation model: the rail
lists five modules, each module answers one question and holds segmented tabs.

**Brand, header and home (both consoles).** Brand tile + product name only: **ARTREKHA** with a bicorne hat worn en bataille
mark (`web/src/components/BicorneIcon.tsx`, Lucide outline style), **ANTEX** with a shield. Header right,
in order: `MOCK | LIVE` data toggle, the operating mode pill (`mode ACHIEVE` in ARTREKHA, `mode
DECEIVE|OBSERVE|OFF` in ANTEX), the signed-in user menu, then product actions (ARTREKHA: Lockdown).
The home tab presents data the same way in both: a one-line headline with coloured counts and a
sub-line, a Plotly swimlane chart (lanes = cells / attackers, bands = state, markers = events) with
an inline legend, then "Waiting on you" decision rows. KPI tiles live one level down (ARTREKHA Cells,
ANTEX Attackers > Clients). MOCK uses client-side demo data and never sends writes.

## 1. Visual Theme & Atmosphere
Precision security-architecture command plane built on a deep obsidian telemetry aesthetic (`#0d0a0c` to `#141014`, warm-tinted) with razor-sharp `1px` architectural hairlines, blueprint grid surfaces behind interactive topology plots, and crisp monospace data typography. High contrast with deliberate restraint: Signal Red (`#dc2626`) drives primary governance actions, navigation focus and pending human sign-off gates; tactical amber (`#f59e0b`) marks warnings and pending/MOCK states, cool cyan (`#06b6d4`) anchors read-only Argus research rails, emerald (`#10b981`) confirms active containment, and crimson (`#ef4444`) signals dropped/quarantined boundaries or fail-closed lockdowns.

## 2. Color Palette & Roles
### Primary Foundation
- **Void Obsidian (`#0d0a0c`)**: Root canvas background and subtle blueprint dot-grid underlay (red dots).
- **Tactical Slate (`#141014`)**: Primary structural panels, top header bar, and chart containers.
- **Elevated Charcoal (`#1c171b` to `#241d22`)**: Interactive tiles, slide-over inspector drawers, and centered modal surfaces.

### Accent & Interactive
- **Signal Red (`#dc2626`, soft `#fca5a5`)**: Primary workflow actions, active navigation, brand mark, view-description accents, sign-off boxes, current lifecycle step, policy hashes, and the L2/L3 enforcement-boundary emphasis.
- **Tactical Amber (`#f59e0b`)**: Warning and pending status only: MOCK mode badge, high-severity attention, escalated decisions, cost warnings.
- **Argus Cyan (`#06b6d4`)**: Read-only HTTPS/443 research rail traces, secondary telemetry, and focused input rings.

### Typography & Text Hierarchy
- **Alloy Ink (`#e2e2e8`)**: Primary headings, entity names, and active controls.
- **Muted Steel (`#94a3b8`)**: 1-line view description summaries and secondary labels.
- **Hairline Graphite (`#282a2e`)**: `1px` panel dividers, gridlines, and structural card borders.

### Functional Status States
- **Enforcing Emerald (`#10b981`)**: Approved L4 endpoints, running sealed containers (`internal=true`), and LIVE mode active pill.
- **Quarantine Crimson (`#ef4444`)**: Dropped CDN/bogon/excluded targets, policy blocks, stopped pods, and Emergency Lockdown triggers.

## 3. Typography Rules
- **Space Grotesk**: Headline display titles (`600` to `700` weight, `-0.01em` tracking, `18px` to `24px`).
- **Inter**: Compact navigation tabs, action buttons, and 1-line view descriptions (`500` to `600` weight, `12.5px` to `14px`).
- **JetBrains Mono**: CIDRs, SHA-256 policy digests, Ed25519 key fingerprints, container names, L4 tuples, `nftables.conf`, and Kubernetes NetworkPolicy YAML (`400` to `600` weight, `11.5px` to `12.5px`).

## 4. Component Stylings
- **Buttons**: Sharp `4px` (`ROUND_FOUR`) corners, `1px` structural borders, compact `6px 12px` padding, uppercase micro-badges for status triggers.
- **Mode Switcher (`MOCK | LIVE`)**: Segmented header control clearly separating client-side demo state (amber) from real control-plane state (emerald).
- **View Description Bar**: Full-width sleek strip at the top of each drill-down view with a `3px` left accent border and concise 1-sentence purpose summary.
- **Overlays (`Drawer` & `Modal`)**: Slide-over right inspector (`480px`) and centered modal (`620px` / `880px`) concealing dense YAML, `nftables`, manifests, and audit streams until clicked.

## 5. Layout Principles
- **Progressive Disclosure**: Level 0 full-bleed interactive Plotly topology map -> Level 1 subsystem Plotly flow graphs (`Gates & Funnel`, `L2-L4 Firewall`, `Containers`, `RunPod GPUs`, `Argus Rail`, `Policy Router`) -> Level 2 contextual inspector drawer & sign-off modals.
- **Grid & Density**: `8px` base unit (`16px` canvas padding, `12px` card gutters, `1440px` max content width) preserving breathing room around visual plots.

## 6. Design System Notes for Stitch Generation
- **Atmosphere keywords**: Deep warm-obsidian tactical security architecture console, crisp `4px` corners, subtle blueprint grid, signal-red primary with amber/cyan status accents, high-legibility monospace telemetry. (ANTEX: the same with cool obsidian and Deception Blue.)
- **Component prompts**: Sticky top bar with segmented `MOCK | LIVE` switch, TTL countdown pill, lockdown trigger, compact subsystem tabs, 1-line accented view description strip, full-width interactive network relationship graph canvas, and bottom status tile dock.
