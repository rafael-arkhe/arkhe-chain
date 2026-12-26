---
name: "Arkhe Glass-Box"
description: "Calm, high-clarity dark-first design system for Arkhe AGI Glass-Box Workspace and ActionGate L2 governance."
---

## Overview

Arkhe Glass-Box is designed around **Radical Transparency and Calm**. Instead of a black-box chat stream or high-anxiety sci-fi neon, the interface presents a composed, three-column cognitive workspace where the user partners with an AGI system whose `BeliefState`, reasoning, and `ActionGate L2` approvals remain legible and controllable at a glance.

- **Target Audience:** AI researchers, safety auditors, and technical operators managing autonomous workflows and ActionGate L2 governance.
- **Visual Style:** Calm Technical Dark-First UI. Deep slate surfaces (`#0F172A` base), subtle tonal layering without heavy drop shadows, crisp `1px` ghost borders, and strictly semantic status colors (emerald for approved/valid, amber for thinking/uncertain, soft red for containment/ActionGate hold, calm blue for listening).

## Colors

The palette anchors on Deep Slate (`#0F172A`) for background and structural calm, paired with semantic governance colors used exclusively for state signaling—never decoratively.

- **Deep Slate (`#0F172A`):** Primary structural canvas and dark-mode ground.
- **Emerald (`#10B981`):** Approved actions, valid sessions, and verified conclusions.
- **Amber (`#F59E0B`):** Active deliberation, chain-of-thought processing, and epistemic uncertainty.
- **Containment Red (`#EF4444`):** ActionGate L2 pauses, blocked actions, and global containment triggers.
- **Listening Blue (`#3B82F6`):** Idle/listening state awaiting user input.

```yaml
colors:
  deep-slate: "#0F172A"
  on-deep-slate: "#F1F5F9"
  success: "#10B981"
  on-success: "#052E16"
  success-container: "#064E3B"
  on-success-container: "#A7F3D0"
  warning: "#F59E0B"
  on-warning: "#451A03"
  warning-container: "#451A03"
  on-warning-container: "#FDE68A"
  danger: "#EF4444"
  on-danger: "#1C1C1C"
  danger-container: "#450A0A"
  on-danger-container: "#FECACA"
  listening: "#3B82F6"
  on-listening: "#1E1E1E"
  listening-container: "#172554"
  on-listening-container: "#BFDBFE"
  light:
    primary: "#0F172A"
    on-primary: "#FFFFFF"
    primary-container: "#E2E8F0"
    on-primary-container: "#0F172A"
    secondary: "#475569"
    on-secondary: "#FFFFFF"
    surface: "#F8FAFC"
    surface-container-low: "#F1F5F9"
    surface-container: "#E2E8F0"
    surface-container-high: "#CBD5E1"
    on-surface: "#0F172A"
    on-surface-variant: "#475569"
    outline: "#94A3B8"
    outline-variant: "#CBD5E1"
  dark:
    primary: "#E2E8F0"
    on-primary: "#0F172A"
    primary-container: "#1E293B"
    on-primary-container: "#F1F5F9"
    secondary: "#94A3B8"
    on-secondary: "#0F172A"
    surface: "#0F172A"
    surface-container-low: "#131C31"
    surface-container: "#1E293B"
    surface-container-high: "#273549"
    on-surface: "#F1F5F9"
    on-surface-variant: "#94A3B8"
    outline: "#475569"
    outline-variant: "#334155"
```

## Typography

**Inter** provides crisp, neutral legibility for interface controls, reasoning summaries, and governance cards. **JetBrains Mono** is reserved for telemetry timestamps, hashes, confidence percentages, code diffs, and ActionGate L2 identifiers (`tabular-nums` enabled).

```yaml
typography:
  display-lg:
    fontFamily: "Inter"
    fontSize: 36px
    fontWeight: 600
    lineHeight: 44px
    letterSpacing: -0.5px
  display-lg-mobile:
    fontFamily: "Inter"
    fontSize: 28px
    fontWeight: 600
    lineHeight: 36px
    letterSpacing: -0.25px
  headline-lg:
    fontFamily: "Inter"
    fontSize: 22px
    fontWeight: 600
    lineHeight: 28px
    letterSpacing: -0.25px
  headline-md:
    fontFamily: "Inter"
    fontSize: 18px
    fontWeight: 600
    lineHeight: 24px
    letterSpacing: -0.15px
  title-md:
    fontFamily: "Inter"
    fontSize: 15px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: 0px
  body-md:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 22px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Inter"
    fontSize: 12px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
  label-lg:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 500
    lineHeight: 18px
    letterSpacing: 0.1px
  label-sm:
    fontFamily: "Inter"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0.2px
  mono-md:
    fontFamily: "JetBrains Mono"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  mono-sm:
    fontFamily: "JetBrains Mono"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0px
```

## Layout & Spacing

The desktop workspace uses a **Three-Column Modular Grid** (`1fr` / `2fr` / `1.15fr` on `1280px+` viewports) with resizable/collapsible panel proportions and a `4px` base unit (`8px` primary rhythm). On smaller viewports, columns stack cleanly with the Cognitive State & ActionGate drawer accessible at the top.

```yaml
spacing:
  gutter-xs: 4px
  gutter-sm: 8px
  gutter-md: 12px
  gutter-lg: 16px
  gutter-xl: 24px
  section: 32px
  page-margin: 16px
```

## Elevation & Depth

Hierarchy is expressed through **tonal surface stepping** (`surface` `#0F172A` -> `surface-container-low` `#131C31` -> `surface-container` `#1E293B` -> `surface-container-high` `#273549`) paired with subtle `1px` ghost borders (`outline-variant`). Drop shadows are avoided in favor of crisp surface contrast so long analytical sessions remain free of visual noise.

## Shapes

Controlled, technical corner radii keep panels structured and scannable without feeling rigid.

```yaml
rounded:
  sm: 4px
  DEFAULT: 8px
  md: 10px
  lg: 12px
  xl: 16px
  full: 9999px
```

## Motion & Micro-interaction

Transitions are calm, deliberate, and capped at `200ms ease-in-out`. When Arkhe is thinking or deliberating, the Cognitive State Ring pulses gently rather than spinning frantically, signaling measured reasoning rather than urgency.

```yaml
motion:
  state-change:
    duration: 200ms
    delay: 0ms
    timingFunction: ease-in-out
  panel-expand:
    duration: 200ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
  pulse-deliberate:
    duration: 2400ms
    delay: 0ms
    timingFunction: ease-in-out
```

## Voice & Content Strategy

- **Tone:** Clear, objective, accountable, and calm. Never anthropomorphic fluff or alarmist jargon.
- **Capitalisation:** Sentence case for headings, status labels, and ActionGate cards; uppercase only for compact technical badges (`L2`, `UTC`, `DRAFT`).
- **Action Labels:** Explicit verb-object phrases (`Aprovar e Salvar`, `Ver Rascunho`, `Revogar Acesso`, `Contenção Global`).
- **Numbers & Timestamps:** Always `tabular-nums` in `JetBrains Mono` for percentages, timestamps, and audit IDs.

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Badge** → `@components/badge.html` — `badge-numeric`, `badge-dot`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **Card** → `@components/card.html` — `card-elevated`, `card-action`, `card-interactive`, `card-interactive-2`
- **Slider** → `@components/slider.html` — `slider-continuous`, `slider-discrete`, `slider-range`
