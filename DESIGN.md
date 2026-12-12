# X-Easy Design System (`DESIGN.md`)

Unified design specification for all **X-Easy** open-source self-hosted tools (originating from **X-Easy Geoblocking Proxy**).

---

## 1. Visual Philosophy

- **One permanent, timeless colorway (no Light/Dark toggle):** Every X-Easy tool ships with a single cohesive palette — **Matte Espresso-Black**, **Smoked Bronze-Umber**, **Warm Stone Taupe**, **Off-White Warm Beige**, and **Vivid Burnt Orange** — completely free of generic SaaS blue.
- **One framed architectural instrument:** Desktop views sit inside a single crisp framed shell (`max-width: 1180px`) with a left navigation rail (`224px`), a flush 4-column top traffic ledger, and hairline-divided workspace sections (no repetitive floating SaaS cards).
- **Mobile-native below `900px`:** Full-bleed shell, fixed 5-column thumb-reachable bottom navigation (`54px + safe-area-inset-bottom`), unsaved-changes bar docked directly above the bottom nav, `42px+` touch targets, and automatic table-to-card conversion below `720px` (zero horizontal overflow).
- **Signature brand mark & backdrop:** The faceted geometric `X` logo (`assets/xeasy-logo.svg` — smoked umber, stone taupe, warm beige, burnt orange diamond core) paired with a subtle `144×144` inline-SVG faceted diamond background pattern.
- **100% offline & strict CSP compatible:** Zero external font/icon CDNs; `color-scheme: dark` ensures native scrollbars and form controls stay dark everywhere.

### Anti-Patterns (Never Use in X-Easy UIs)
- No light/dark theme switcher clutter — one unified signature aesthetic.
- No generic blue/cyan/purple SaaS palettes.
- No stacked identical cards with shadows around every section, no numbered tabs (`01`/`02`), no emoji headings, no ALL-CAPS prose, no decorative `→` arrows.

---

## 2. Color Tokens (Option 3 — Smoked Umber, Taupe, Beige & Burnt Orange)

```css
:root {
  color-scheme: dark;

  --canvas: #0E0D0C;
  --panel: #161412;
  --rail: #12100F;
  --band: #1F1C19;
  --input: #100F0D;

  --ink: #F5EFE2;
  --ink-2: #D4CCC0;
  --muted: #978E83;

  --line: #302B26;
  --line-strong: #4D453D;

  --taupe: #7B6F64;
  --taupe-hi: #B2A597;
  --taupe-wash: rgba(123, 111, 100, 0.22);

  --accent: #DF6A24;
  --accent-hi: #EC7A35;
  --accent-wash: rgba(223, 106, 36, 0.15);
  --accent-ink: #100E0C;

  --ok: #6EA87F;
  --ok-wash: rgba(110, 168, 127, 0.16);
  --danger: #DB5E52;
  --danger-wash: rgba(219, 94, 82, 0.16);
  --warn: #E5AF52;
  --warn-wash: rgba(229, 175, 82, 0.16);

  --shell-shadow: 0 28px 72px rgba(0, 0, 0, 0.7);

  --bg-pattern: url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' width='144' height='144' viewBox='0 0 144 144'%3E%3Cg fill='none' stroke-width='1'%3E%3Cpath d='M72 8L136 72L72 136L8 72Z' stroke='%237B6F64' stroke-opacity='0.18'/%3E%3Cpath d='M72 32L112 72L72 112L32 72Z' stroke='%23F5EFE2' stroke-opacity='0.06'/%3E%3Cpath d='M0 0L28 28M144 0L116 28M0 144L28 116M144 144L116 116' stroke='%234A423B' stroke-opacity='0.26'/%3E%3Cpath d='M72 0V14M72 130V144M0 72H14M130 72H144' stroke='%23DF6A24' stroke-opacity='0.16'/%3E%3C/g%3E%3C/svg%3E");
  --bg-vignette: radial-gradient(ellipse 90% 60% at 50% 0%, rgba(123, 111, 100, 0.14) 0%, rgba(14, 13, 12, 0) 68%);
}
```

---

## 3. Brand Logo

- **Primary SVG (`assets/xeasy-logo.svg`):** 1:1 faceted geometric `X` in `#4A423B` (smoked umber), `#7B6F64` (stone taupe), `#F5EFE2` (off-white beige), and `#DF6A24` (burnt orange faceted diamond core) on `#100F0E`.
- Used directly as both the browser favicon (`<link rel="icon" type="image/svg+xml" href="/logo.svg">`) and `26×26` topbar wordmark emblem.

---

## 4. Typography & Layout Rules

- **UI Font:** `"Space Grotesk", "Avenir Next", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif` (`14.5px`, `line-height: 1.55`, prose capped at `68ch`).
- **Monospace Font:** `"JetBrains Mono", "SFMono-Regular", ui-monospace, Menlo, Consolas, monospace` — used strictly for IPs, ports, hostnames, ISO codes, timestamps, and tabular counters (`white-space: nowrap` on inline `code`).
- **Desktop (`> 900px`):** `1180px` framed `.shell` → `224px` left `.rail` + `.workspace` (4-col `.ledger` + hairline-separated `.section` blocks).
- **Mobile (`<= 900px`):** Full-bleed shell, `2×2` `.ledger`, `.save-bar` fixed directly above the 5-tab `.mobile-nav`, `42px+` controls, and two-line mobile log rows below `720px`.
