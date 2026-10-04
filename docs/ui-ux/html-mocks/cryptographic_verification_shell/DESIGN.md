---
name: Cryptographic Verification Shell
colors:
  surface: '#10141a'
  surface-dim: '#10141a'
  surface-bright: '#353940'
  surface-container-lowest: '#0a0e14'
  surface-container-low: '#181c22'
  surface-container: '#1c2026'
  surface-container-high: '#262a31'
  surface-container-highest: '#31353c'
  on-surface: '#dfe2eb'
  on-surface-variant: '#c0c7d1'
  inverse-surface: '#dfe2eb'
  inverse-on-surface: '#2d3137'
  outline: '#8a919b'
  outline-variant: '#404750'
  surface-tint: '#96ccff'
  primary: '#b5d9ff'
  on-primary: '#003353'
  primary-container: '#79c0ff'
  on-primary-container: '#004e7b'
  inverse-primary: '#00639a'
  secondary: '#a2c9ff'
  on-secondary: '#00315c'
  secondary-container: '#0071c7'
  on-secondary-container: '#f0f4ff'
  tertiary: '#e1cdff'
  on-tertiary: '#41008b'
  tertiary-container: '#caabff'
  on-tertiary-container: '#5e26ae'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#cee5ff'
  primary-fixed-dim: '#96ccff'
  on-primary-fixed: '#001d32'
  on-primary-fixed-variant: '#004a76'
  secondary-fixed: '#d3e4ff'
  secondary-fixed-dim: '#a2c9ff'
  on-secondary-fixed: '#001c38'
  on-secondary-fixed-variant: '#004882'
  tertiary-fixed: '#ecdcff'
  tertiary-fixed-dim: '#d5bbff'
  on-tertiary-fixed: '#270058'
  on-tertiary-fixed-variant: '#5a21ab'
  background: '#10141a'
  on-background: '#dfe2eb'
  surface-variant: '#31353c'
typography:
  headline-lg:
    fontFamily: Inter
    fontSize: 2rem
    fontWeight: '600'
    lineHeight: 2.5rem
    letterSpacing: -0.02em
  headline-lg-mobile:
    fontFamily: Inter
    fontSize: 1.5rem
    fontWeight: '600'
    lineHeight: 2rem
    letterSpacing: -0.015em
  headline-md:
    fontFamily: Inter
    fontSize: 1.25rem
    fontWeight: '600'
    lineHeight: 1.75rem
    letterSpacing: -0.01em
  headline-sm:
    fontFamily: Inter
    fontSize: 1rem
    fontWeight: '600'
    lineHeight: 1.5rem
    letterSpacing: '0'
  body-lg:
    fontFamily: Inter
    fontSize: 0.9375rem
    fontWeight: '400'
    lineHeight: 1.5rem
  body-md:
    fontFamily: Inter
    fontSize: 0.875rem
    fontWeight: '400'
    lineHeight: 1.375rem
  body-sm:
    fontFamily: Inter
    fontSize: 0.8125rem
    fontWeight: '400'
    lineHeight: 1.25rem
  mono-lg:
    fontFamily: JetBrains Mono
    fontSize: 0.875rem
    fontWeight: '500'
    lineHeight: 1.25rem
    letterSpacing: -0.01em
  mono-md:
    fontFamily: JetBrains Mono
    fontSize: 0.8125rem
    fontWeight: '400'
    lineHeight: 1.125rem
  mono-sm:
    fontFamily: JetBrains Mono
    fontSize: 0.75rem
    fontWeight: '400'
    lineHeight: 1rem
  label-md:
    fontFamily: JetBrains Mono
    fontSize: 0.6875rem
    fontWeight: '600'
    lineHeight: 0.875rem
    letterSpacing: 0.06em
  label-sm:
    fontFamily: JetBrains Mono
    fontSize: 0.625rem
    fontWeight: '500'
    lineHeight: 0.75rem
    letterSpacing: 0.08em
rounded:
  sm: 0.125rem
  DEFAULT: 0.25rem
  md: 0.375rem
  lg: 0.5rem
  xl: 0.75rem
  full: 9999px
spacing:
  gutter: 1rem
  gutter-mobile: 0.5rem
  margin: 1.5rem
  margin-mobile: 0.75rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 0.75rem
  space-lg: 1rem
  space-xl: 1.5rem
---

## Brand & Style
The design system embodies an uncompromising, fail-closed ethos. Designed for security architects, verification engineers, and autonomous agent supervisors, the UI operates under an "evidence-first" premise: every assertion, state transition, and cryptographic payload must be deterministically visible and auditable.

The visual style merges the focused utility of GitHub Dark Mode with the surgical density of high-precision terminal user interfaces (TUIs). It rejects skeuomorphism, ambient glows, decorative gradients, and atmospheric lighting. Instead, it relies strictly on functional 1px structural framing, monospace precision, and distinct state signaling. The aesthetic is austere, deliberate, and mathematically disciplined—conveying absolute operational integrity and low-latency system feedback.

## Colors
The color architecture enforces a high-contrast dark state designed to prevent visual fatigue while prioritizing rapid, error-free scanning of verification outcomes.

### Functional Palette
- **Canvas Base (`#0A0A1A`):** The foundational substrate representing the secure core execution environment.
- **Surface Panels (`#0D1117`):** Elevated structural containers, audit logs, and component surfaces.
- **Subtle Border (`#1C2128`):** Baseline structural delimiter providing 1px separation between non-colliding UI regions.
- **Active Border (`#30363D`):** Applied to active panels, focused interactive nodes, and hover-state triggers.
- **Text Primary (`#E6EDF3`):** High-readability primary foreground for critical labels, headers, and values.
- **Text Secondary (`#8B949E`):** De-emphasized labels, property keys, and contextual descriptions.
- **Text Dim / Tertiary (`#484F58`):** Disabled actions, structural metadata, timestamps, and bracket enclosures.

### Cryptographic Status & Accent Tokens
- **Verified / Success (`#3FB950`):** Deterministic signature validity, matched zero-knowledge proofs, and authenticated artifacts.
- **Partial / Warning (`#D29922`):** Unverified side-effects, non-critical attestation delays, or stale state locks.
- **Failed / Danger (`#F85149`):** Hash mismatch, unauthorized model mutation, or immediate fail-closed shutdown.
- **Pending / Info (`#58A6FF`):** In-flight consensus, pipelined verification jobs, or non-terminal telemetry.
- **Blocked (`#A371F7`):** Quarantined agents, halted execution paths, and cryptographic access denial.
- **Accent (`#79C0FF`):** Focus rings, interactive highlights, and terminal command paths.

## Typography
The system enforces a dual-typeface protocol:
1. **Inter:** Used exclusively for high-level structure, panel titles, human-authored documentation, and administrative controls. It provides neutral, unopinionated structure without distracting from the data.
2. **JetBrains Mono:** The primary interface voice for technical and verification contexts. Applied to cryptographic hashes, Merkle roots, sequence numbers, Content Identifiers (CIDs), runtime arguments, and status badges.

All label typography defaults to tabular figures (`font-variant-numeric: tabular-nums`) to prevent layout shifting during high-frequency data streams. Cryptographic strings exceeding panel constraints must truncate mid-string (e.g., `0x71a2…e4b1`) rather than wrap arbitrarily.

## Layout & Spacing
The layout operates on a compact 4px structural grid optimized for information density and multi-pane observation.

### Grid & Density
- **Desktop (≥ 1280px):** Multi-pane split architecture with a fixed verification inspector rail (360px), collapsible process tree sidebar (240px), and fluid telemetry workspace spanning the remaining width.
- **Tablet (768px – 1279px):** Inspector transitions into a bottom drawer or tabbed panel; secondary metrics collapse into secondary tabs.
- **Mobile (< 768px):** Single-column stacked layout with persistent top status bar indicating the global integrity state.

Layout containers preserve visual density by minimizing internal padding: panels use `space-md` or `space-lg`, while data tables and raw stream buffers utilize tight vertical increments of `space-xs` and `space-sm` to maximize visible evidence per viewport.

## Elevation & Depth
Depth in this design system is achieved strictly through tonal layering and razor-sharp border boundaries. Shadows are absent by default; zero-blur drop shadows and glow effects are banned to ensure terminal-like legibility and zero visual noise.

### Layering Hierarchy
- **Level 0 (Canvas Base):** `#0A0A1A` — The foundational backdrop for the entire viewport.
- **Level 1 (Panels & Tables):** `#0D1117` — Enclosed in a solid 1px `#1C2128` perimeter.
- **Level 2 (Active Inspections / Modals):** `#161B22` — Enclosed in 1px `#30363D` with an optional 1px inset border (`#30363D`) for focus.
- **Focus & Selection:** Active elements use a 1px outline or border transition to `#79C0FF` or the corresponding status color (`#3FB950`, `#F85149`), maintaining absolute geometric crispness without blur.

## Shapes
To align with high-precision instruments and command-line environments, shape geometry is kept nearly flat.
- Elements employ a strict `0.25rem` (4px) corner radius for primary cards, buttons, and inputs.
- Micro-elements such as cryptographic chips, tags, and inline key-value blocks utilize a compact `0.125rem` (2px) corner radius.
- System notifications, verification pill markers, and circular nodes do not use full pill rounding; they remain squared or slightly softened (`rounded-sm`) to reinforce a rigid, mechanical aesthetic.

## Components

### Buttons & Interactive Controls
- **Primary:** Background `#1F6FEB`, foreground `#FFFFFF`, border 1px solid transparent. Active: `#388BFD`. Focus: 1px outline `#79C0FF` with 2px offset.
- **Secondary / Ghost:** Background `#0D1117`, foreground `#C9D1D9`, border 1px solid `#30363D`. Hover: Background `#161B22`, border `#8B949E`.
- **Destructive / Fail-Closed:** Background `#210E14`, foreground `#F85149`, border 1px solid `#F85149`. Triggers immediate cryptographic state invalidation.
- Sizing: Standard height is 28px for micro actions, 32px for primary actions. Typography is set to `mono-sm` or `body-sm`.

### Chips & Status Badges
- Constructed exclusively with `JetBrains Mono` at `label-md` or `label-sm`.
- Capitalized or uppercase representation with leading deterministic glyphs (e.g., `[✓] VERIFIED`, `[!] FAILED`, `[~] PENDING`).
- **Success Chip:** Border 1px solid `#238636`, background `rgba(46, 160, 67, 0.15)`, text `#3FB950`.
- **Fail Chip:** Border 1px solid `#DA3633`, background `rgba(248, 81, 73, 0.15)`, text `#F85149`.
- **CID / Hash Chip:** Border 1px solid `#30363D`, background `#161B22`, text `#8B949E`. Includes inline one-click hash copy trigger.

### Data Tables & Log Streams
- Compact rows with 32px maximum height. Alternating rows rely on subtle hover states (`#161B22`) rather than zebra striping.
- Explicit column dividers using 1px solid `#1C2128`.
- Cell alignment: Monospace numbers and hashes right-aligned; entity identifiers and timestamps left-aligned.

### Input Fields & Terminal Consoles
- Background `#0A0A1A`, border 1px solid `#30363D`, text `#E6EDF3`.
- Placeholder text in `#484F58` with command prompt indicator `> ` prepended.
- Focused state: Border snaps immediately to `#79C0FF` without glowing ambient drop shadows.

### Cards & Evidence Containers
- Surface `#0D1117`, enclosed in a 1px solid `#1C2128` perimeter.
- Structured header containing an uppercase label (`label-md`), hash manifest indicator, and state indicator dot.
- Content separated by 1px horizontal rule (`#1C2128`).

### Specialized Component: Cryptographic Attestation Block
- Dedicated inspector block rendering zero-knowledge proofs and digital signatures.
- Left-edge accent border (2px) indicating system state: `#3FB950` for cryptographically proven, `#F85149` for invalid signature.
- Monospace breakdown of public key, algorithm (`Ed25519` / `ECDSA`), block height, and timestamp.