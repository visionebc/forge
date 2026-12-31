<!-- group: P · Product -->
# FORGE design system

This document describes the visual and interaction design as implemented in `static/forge.css`, `static/forge.js`, `templates/base.html`, `templates/macros.html` and `templates/settings/*`. The header comment of the stylesheet sets the direction: "Swiss/minimal, dense dashboard… Brand gradient is an ACCENT only. Status is never colour-only." The application chrome follows SATOM's conventions.

## Layout

```
┌──────────────────────────── top bar (52px, sticky) ─────────────────────────────┐
│ ☰  [logo] FORGE                      [🔍 Search docs, functions, endpoints…] (A) user ▾ │
├──────────────┬─────────────────────────────────────────────────────────────────┤
│ sidebar      │ content (max 1500px, padding 1.25rem 1.5rem 3rem)               │
│ 260px sticky │  flash message                                                   │
│ Dashboard    │  h1 + muted intro                                                │
│ RESEARCH     │  cards / KPI grid / tables                                       │
│ …            │                                                                  │
│ ──────────   ├─────────────────────────────────────────────────────────────────┤
│ ⚙ Settings   │ footer: FORGE v… — © year … · Documentation                      │
└──────────────┴─────────────────────────────────────────────────────────────────┘
```

**Top bar** (`.f-topbar`):
- Sticky, 52 px tall (`--f-topbar-h`), surface background with a bottom border.
- Contents, left to right: the navigation toggle (`#burger`), the brand (30 px logo plus "FORGE" in letter-spaced gradient text), a spacer, the docs search form (up to 340 px wide), and the user menu.

**User menu** (`details.f-menu.f-user-menu`):
- The summary shows the avatar initial on the gradient, the username and a chevron.
- The panel shows a header with username and level badge, then **Profile**, **Documentation**, a **Theme** select, a divider, and **Sign out** (danger colour).

**Sidebar** (`.f-side`, 260 px, `--f-sidebar`):
- Sticky below the top bar and scrolls on its own.
- Group headings (`h4`): 10.5 px, uppercase, muted.
- Links: 36 px minimum height, icon plus label. The active link has the surface-2 background and a 3 px purple inset bar (`--f-brand-1`).
- **Settings** sits at the bottom (`.f-nav-bottom`, `margin-top: auto`) under a divider and is rendered only for admins.

**Footer** (`.f-footer`): centred, 12 px, muted, on the surface colour, below the content.

**Settings layout** (`.f-settings-layout`):
- A 240 px left menu plus the page.
- The menu (`.f-settings-nav`) is a sticky card titled "Settings", with icon group headings and links.
- The active item uses a 3 px *cyan* inset bar (`--f-brand-2`) and `aria-current="page"`.
- The menu is defined once, in `templates/settings/_nav.html`. Every Settings page extends `settings/_base.html` and sets `section`.

**Docs layout** (`doc.html`):
- Two columns: the article card and a 240 px sticky aside (`top: 70px`) with "On this page" and "All documents".
- Below 1000 px it collapses to one column (inline `<style>` in the template).
- Mermaid diagrams render from `pre.mermaid` with the tokens of the current theme, and are drawn again when it changes. The whole drawing always fits the page; **Expand** (or a click) opens the full-screen viewer with zoom and pan (`diagrams()` and `viewer()` in `forge.js`).
- In a diagram, `class NODE kind` gives a part its colour: `app` (FORGE, purple), `data` (storage, cyan), `ext` (outside systems, blue), `lab` (tests and decisions, amber), `human` (people, green), `root` (root or failure, red). Aim for at most 900 px wide and 900 px high; split a larger one.

**Documentation menu** (`templates/devdocs/_base.html`): two parts, *User manual* and *Developers and reference*, each with collapsible groups: icon, name and number of pages. No letters or numbers before a name, here or in the Settings menu.

**Sign-in page**: a centred card (`.login-card`, max 380 px, radius 12 px) with a 120 px logo, the letter-spaced title "FORGE", the subtitle, and a full-width primary button.

**Error pages**: plain HTML with `.err-page` (max 640 px, `15vh` top margin) showing the status code, the message and "← back · dashboard". The page has no `data-theme` attribute, so it always uses the dark default tokens. Its "← back" link is `javascript:history.back()`, which the CSP below blocks; "dashboard" works.

## Themes

- Three values: **System** (default), **Dark** and **Light**. The theme is the `data-theme` attribute on `<html>`; `base.html` and `login.html` ship `data-theme="system"`.
- `forge.js` is loaded synchronously in `<head>`. It reads `localStorage["forge-theme"]` and sets `data-theme` before the body is painted, which avoids a flash of the wrong theme.
- The **Theme** select in the user menu writes the choice back to `localStorage["forge-theme"]` and applies it immediately. The choice is per browser, not per account.
- `system` follows `prefers-color-scheme`: the light palette applies under `@media (prefers-color-scheme: light)`, otherwise dark.
- Each theme sets `color-scheme`, so native controls (scrollbars, selects, date inputs) match.
- The sidebar collapsed state is also remembered per browser (`localStorage["forge-side"]`, desktop only).

## Colour tokens

| Token | Dark (`:root`, `[data-theme="dark"]`) | Light (`[data-theme="light"]`, system-light) | Use |
|---|---|---|---|
| `--f-bg` | `#0b1020` | `#f6f7fb` | page background, inputs, row-edit panel |
| `--f-surface` | `#121a2e` | `#ffffff` | top bar, sidebar, cards, KPI tiles, menus, footer |
| `--f-surface-2` | `#18223a` | `#f1f3f9` | hover, active nav item, buttons, bar track |
| `--f-border` | `rgba(148,163,184,.16)` | `rgba(15,23,42,.12)` | every 1 px border and table rule |
| `--f-text` | `#e6e9f2` | `#0f172a` | body text |
| `--f-muted` | `#94a3b8` | `#475569` | secondary text, headings h3, table headers, icons |
| `--f-link` | `#7dd3fc` | `#0369a1` | links |
| `--f-ok` | `#34d399` | `#047857` | success badges, ok callouts, check icons |
| `--f-warn` | `#fbbf24` | `#b45309` | warning badges and callouts |
| `--f-bad` | `#f87171` | `#b91c1c` | error badges, danger buttons, error callouts |
| `--f-info` | `#60a5fa` | `#1d4ed8` | informational badges, flash border |
| `--f-neutral` | `#94a3b8` | `#475569` | neutral badges |
| `--f-ring` | `#22d3ee` | `#7c3aed` | focus ring |
| `--f-code-bg` | `#0a0f1d` | `#f1f5f9` | `pre` blocks |
| `--f-brand-1` | `#a855f7` | (same) | brand purple: active nav bar, active tab, `b-brand` |
| `--f-brand-2` | `#22d3ee` | (same) | brand cyan: active Settings item, button hover border |
| `--f-grad` | `linear-gradient(90deg, #a855f7, #22d3ee)` | (same) | brand wordmark, avatar, primary buttons, bar fill |
| `--f-radius` | `8px` | (same) | cards, KPI tiles, menus, `pre`, empty states |

The brand colours, gradient and radius are not redefined in the light theme. Text on the gradient (primary buttons, avatar) is always `#0b1020`.

## Typography

- **Family**: Inter (variable, self-hosted `static/vendor/inter/InterVariable.woff2`, weights 100–900, `font-display: swap`). Fallbacks: system-ui, -apple-system, "Segoe UI", sans-serif.
- **Monospace**: `ui-monospace, "JetBrains Mono", Menlo, monospace` at 12.5 px. Used for `.mono`, `code`, `pre` and textareas. CVE ids, slugs, hashes, firmware strings and JSON are always monospace.
- **Base**: 14 px, line-height 1.5.
- **Numbers**: tables and KPI values use `font-variant-numeric: tabular-nums`.

| Element | Size / weight |
|---|---|
| `h1` | 1.35rem / 650, letter-spacing −.01em |
| `h2` | 1.05rem / 650 |
| `h3` | .92rem / 650, uppercase, muted, letter-spacing .04em |
| `.small` | 12px |
| KPI value `.f-kpi .v` | 1.6rem / 650 (label 12px muted, detail 11px muted) |
| Table header | 11.5px / 600, uppercase, muted, letter-spacing .04em |
| Sidebar / Settings group heading | 10.5px, uppercase, muted, letter-spacing .08em |
| Badge | 11.5px / 600 |
| Button | 13px / 550 |
| Form label `label.f` | 12px / 600, muted |
| Brand wordmark | 1.05rem, letter-spacing .22em, gradient text |

## Spacing, radius, sizing

- **Spacing**:
  - Cards: padding 1rem, bottom margin 1rem.
  - Grid gap 1rem. Form rows (`.row-f`) gap .6rem.
  - Table cells: padding .45rem .5rem.
  - Content area: padding 1.25rem 1.5rem 3rem (1rem below 900 px).
- **Radius**: 8 px (`--f-radius`) for cards, tiles, menus, `pre` and empty states. 6 px for buttons, inputs, nav links and fieldsets. 4 px for callout boxes. 999 px for badges. 12 px for the sign-in card.
- **Hit targets**: buttons and inputs at least 34 px tall, nav links and top-bar buttons at least 36 px, Settings links at least 34 px.
- **Grids**:
  - `.f-grid.k` (KPI tiles): `repeat(auto-fill, minmax(170px, 1fr))`.
  - `.f-grid.two` (card pairs): `repeat(auto-fit, minmax(380px, 1fr))`.
  - `.f-perms` (permission checkboxes): `repeat(auto-fill, minmax(300px, 1fr))`.
- **Elevation**: only menus have a shadow (`0 10px 30px rgba(0,0,0,.25)`), plus the mobile drawer overlay. Everything else is flat, with 1 px borders.

## Components

**Screen help** `.f-help-btn`: the ⓘ beside the `h1` of every screen. The template does nothing: `render()` (`state.rs`) adds it when `docs::screens()` finds an article of the manual whose header names the template. Hover, click or Enter opens the box, with the text and the link to the article. A screen without an article fails the test `the_manual_covers_every_screen`.

**Manual article** `docs/MANUAL_*.md`: `<!-- screen: x.html -->` takes the title and the first paragraph as help text (40–419 characters, no Markdown); `<!-- screen: y.html · Title · Text -->` adds another screen to the same article. Order: what it is for, where to find it, who can use it, picture, numbered legend, steps, problems. Write for somebody who has never seen the product.

**Manual picture** `static/manual/*.webp`: made by `scripts/manual-shots.py` from a FORGE with example data, never from a real one. Light theme, only the content, numbered marks that match the legend. A click shows it in full size.

**Card** `.f-card`: surface background, border, 8 px radius, 1rem padding. `min-width: 0` and `overflow-wrap: anywhere`, so long hashes never break the layout. Sections use `<section class="f-card">` with an `h2`.

**KPI tile** `.f-kpi`: label (`.l`), value (`.v`), detail (`.d`). Also used as a link tile in the Documentation Center.

**Table** `.f-table`:
- Full width, collapsed borders, uppercase muted headers, row hover in surface-2, cells top-aligned.
- Wrap tables in `.f-scroll` (horizontal scroll) whenever columns can overflow.
- Monospace links in cells do not wrap. Monospace cells wrap anywhere.

**Empty state** `.f-empty`: muted, centred, dashed border. The text always tells the user what to do next, for example "No CVEs match. If this is a fresh install, run "Sync KEV"."

**Badge** `.badge-f`: a pill with a 1 px `currentColor` border on a transparent background, an optional icon, and text. Colour classes: `b-ok`, `b-warn`, `b-bad`, `b-info`, `b-neutral`, `b-brand`.

**State → badge mapping** (`m.state()` in `templates/macros.html`; the underscore in the text is replaced by a space):

| State | Class | Icon (`bi-`) |
|---|---|---|
| draft | b-neutral | pencil |
| research | b-info | search |
| generated | b-brand | cpu |
| testing | b-info | hourglass-split |
| failed | b-bad | x-octagon |
| validated | b-ok | check2-circle |
| pending_approval | b-warn | clock |
| approved | b-ok | patch-check |
| published | b-ok | box-seam |
| deprecated | b-neutral | archive |
| revoked | b-bad | slash-circle |
| queued | b-neutral | clock |
| running | b-info | arrow-repeat |
| passed | b-ok | check2-circle |
| error | b-bad | exclamation-octagon |
| done / succeeded | b-ok | check2 |
| cancelled | b-neutral | dash-circle |
| pending | b-warn | hourglass |
| accepted | b-ok | hand-thumbs-up |
| rejected | b-bad | hand-thumbs-down |
| connected | b-ok | plug |
| degraded | b-warn | exclamation-triangle |
| auth_failed | b-bad | key |
| trust_error | b-bad | shield-exclamation |
| disconnected | b-neutral | plug |
| open | b-info | folder2-open |
| analysis | b-info | diagram-3 |
| reproduction | b-warn | bug |
| mitigation | b-brand | shield |
| closed | b-neutral | folder-check |
| anything else | b-neutral | circle |

Other macros:
- `m.bool(b, yes, no)`: `b-ok` with a check icon, or `b-neutral` with a dash icon, each with custom text such as "exportable / not exportable", "active / disabled" or "measured / not measured".
- `m.mclass(c)`: mitigation applicability (no icon). `waf_mitigable` b-ok, `ips_mitigable` b-info, `application_layer` b-warn, `vendor_patch` b-neutral, `configuration` b-info, `not_network_mitigable` b-bad, `research_required` b-warn.
- `m.ai_panel(...)`: the "AI assistance" card used on CVE, research and signature pages.

**Buttons** `.btn-f`:
- Default: surface-2 background, border, cyan border on hover.
- `.primary`: gradient background, dark text, no border. Use it for the one main action of a form.
- `.danger`: red text and border on transparent. Use it for revoke, delete, reject, deactivate and cancel.
- `:disabled`: 50 % opacity, `not-allowed` cursor.
- Icon-only buttons (trash) must have an `aria-label`.
- Inline forms use `.inline`.

**Forms**:
- `label.f` above every field. Fields use `.form-f`: full width, `--f-bg` background, border, 6 px radius, 34 px minimum height.
- Textareas use the monospace font.
- `.row-f` is a wrapping flex row aligned to the bottom, with children at `flex: 1 1 160px`.
- Grouped checkboxes go in `fieldset.f-perms` with `label.f-check` items.
- HTML validation attributes (`required`, `pattern`, `minlength`) mirror the server rules. The server always re-validates.

**Messages**:
- `.flash` (`role="status"`): info border, 10 % info tint. Shows the result of the previous action.
- `.okbox`: green left bar. One-time secrets, pairing review.
- `.warnbox`: amber left bar. Cautions such as "LAB devices only", "Untrusted AI output", separation-of-duties notes.
- `.badbox`: red left bar. Errors, unsupported adapter elements, revoked state. On the sign-in page it has `role="alert"`.

**Tabs** `.tabs-f`: a row of anchor links with an underline. The active tab has text colour and a purple bottom border. They are in-page anchors (signature page) or links between pages (docs reference).

**Disclosure**: `details > summary` (bold, pointer) is the house pattern for progressive disclosure: the edit form, add test case, add provider, history entries, logs and adapter renderings. `details.f-menu` is a dropdown that closes on outside click or Escape. `details.f-rowedit` is an inline row editor (Settings › Users).

**Bars** `.bar`: a three-column grid (170 px label, track, 48 px right-aligned count). The 10 px track is surface-2 and the fill is the gradient. Each track has `role="img"` and an `aria-label` with the count.

**Steps and checks**: `.f-checks` (preflight list with check or cross icons) and `.f-steps` (ordered step log; ok markers green, failed lines red) on Software update.

## Icons

- Bootstrap Icons, self-hosted from `static/vendor/bootstrap-icons/bootstrap-icons.min.css`. Write them as `<i class="bi bi-<name>" aria-hidden="true"></i>`.
- Icons are always decorative and paired with text. The exception is the preflight check icons, which carry `aria-label="ok"` or `aria-label="failed"`.
- Navigation icons: speedometer2 (Dashboard), bug, journal-text, braces, list-check, cpu, box-seam, shield-check, stars, gear-wide-connected, clipboard-data, gear (Settings).

## Responsive behaviour

| Width | Behaviour |
|---|---|
| > 900 px | Sidebar in the grid (260 px column). ☰ collapses it to 0 width (`body.f-collapsed`), and the choice is remembered. |
| ≤ 900 px | One-column shell. The sidebar becomes a fixed off-canvas drawer (`translateX(-100%)`, 0.2 s transition). ☰ toggles `.open`, which slides it in over a 45 % black backdrop. `aria-expanded` follows. Content padding drops to 1rem. The Settings layout becomes one column and its menu is no longer sticky (it is shown above the page). |
| ≤ 1000 px | Docs pages drop the aside to one column. |
| ≤ 640 px | Top bar padding and gaps shrink. The username and the "FORGE" wordmark are hidden (logo and avatar remain). The search input is 42vw wide. |

Card pairs (`.f-grid.two`) stack automatically below about 2 × 380 px. Wide tables scroll horizontally inside `.f-scroll`.

## Accessibility measures in the markup

- `<html lang="en">`. Pages using `base.html` have a title of the form `<page> · FORGE`; the sign-in page is "Sign in · FORGE".
- Landmarks: `header`, `aside` with `aria-label="Main navigation"`, `nav`, `main id="main"`, `footer`. The search form has `role="search"` and an `aria-label`. The Settings menu is an `aside` with `aria-label="Settings menu"` and `aria-current="page"` on the active item.
- The navigation toggle has `aria-label="Toggle navigation"`, `aria-controls="side"` and an `aria-expanded` value kept in sync by `forge.js`. The user-menu summary has `aria-label="User menu"`, and its panel uses `role="menu"` and `menuitem`.
- Decorative icons have `aria-hidden="true"`. Icon-only buttons carry an `aria-label`, for example "Delete test case <name>", "Delete <provider>", "Remove <package>".
- Every form control has an associated `<label for>`, or an `aria-label` where no visible label exists (new note, revocation reason, signature JSON).
- Live feedback: flash messages have `role="status"`, the sign-in error has `role="alert"`, and the update upload progress has `role="status"`.
- Keyboard: a global `:focus-visible` outline (2 px `--f-ring`, 2 px offset). Menus close with Escape. `details`/`summary` is natively keyboard-operable.
- **Status is never colour-only.** Every badge has text, and state badges also have an icon. Coverage, applicability and outcome badges always print the state name.
- `prefers-reduced-motion: reduce` disables all transitions and animations (the drawer slide is the only motion).
- Destructive actions ask for confirmation through `data-confirm`. Sign-in fields set `autocomplete`, `autocapitalize="none"` and `spellcheck="false"`.

## CSP constraints

Every response carries:

```
default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self';
object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'
```

plus `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff` and `Referrer-Policy: same-origin`.

Consequences for UI work:

- **No inline JavaScript.** No `<script>…</script>` blocks, no `onclick=`/`onsubmit=` attributes, and no `javascript:` URLs. All behaviour lives in `static/forge.js` and is attached through data attributes:

| Attribute | Behaviour |
|---|---|
| `data-confirm="…"` on a `<form>` | `confirm()` before submit |
| `data-autorefresh="<seconds>"` | reload the page after N seconds (used while work is queued or running) |
| `data-copy="<element id>"` on a button | copy that element's text, then the label changes to "Copied" |
| `data-watch="<update id>"` on `#live-panel` | poll `/settings/update/status/<id>` every 2 s |
| `data-csrf` on `#pkgupload` | CSRF token for the raw-body update upload (`X-CSRF-Token`) |

- Inline `style="…"` attributes are allowed (`'unsafe-inline'` for styles) and are used for one-off layout. Prefer the component classes.
- All assets are self-hosted under `/static` (Inter, Bootstrap Icons, Mermaid). There are no CDNs.
- Forms may only post to FORGE itself (`form-action 'self'`).

## How to build a new page

1. Start the template with `{% extends "base.html" %}{% import "macros.html" as m %}{% set active = "<nav key>" %}` and a `{% block title %}`. Settings pages extend `settings/_base.html`, use `{% block settings %}` and pass `section` from the handler. Add the item to `settings/_nav.html` only.
2. Render through `state::render` so that `me`, `csrf`, `version` and `year` are available. Pass `msg` from the query string to get the flash message.
3. Begin with an `h1` and a one-paragraph `.muted` intro that states what the page is and its key rule.
4. Put content in `section.f-card` with an `h2`. Use `.f-grid.k` for KPI tiles and `.f-grid.two` for pairs of cards.
5. Use `.f-table` inside `.f-scroll`. Give every empty list an `.f-empty` (or a muted row) that says what to do next.
6. Render every status with `m.state()`, `m.bool()` or `m.mclass()`. Add new states to the map in `macros.html` rather than writing ad-hoc colours. Never convey status by colour alone.
7. Make every state-changing action a `POST` form with `<input type="hidden" name="csrf" value="{{ csrf }}">`. Wrap it in `{% if '<perm>' in me.perms %}` (or `me.is_admin`), using the same permission the handler checks with `need()` / `need_admin()`. Mark destructive forms with `data-confirm` and `btn-f danger`.
8. Use one `btn-f primary` per form. Every field gets a `label.f` with a `for`, and every icon is `aria-hidden="true"`. Icon-only buttons need an `aria-label`.
9. Add no inline script. Implement behaviour in `forge.js` behind a data attribute, and bump the asset query `?v={{ version }}-N` in `base.html` and `login.html` when changing CSS or JS.
10. Pages that show queued or running work add `<div data-autorefresh="N"></div>` conditionally.
11. Use monospace for identifiers, hashes, firmware strings and JSON. Use the `ts`, `short`, `pct` and `tojson_pretty` filters for timestamps, ids, percentages and JSON.
12. Check the page in Dark, Light and System at 1440 px, around 900 px and 390 px, and with keyboard-only navigation.
