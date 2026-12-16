# AegisX — Launch Intro Animation Specification

This document defines the complete visual, motion, timing, and technical architecture for the **AegisX Launch Intro Animation** (derived from `aegisx_launch_intro_animation_1.html`), structured for native 60/120fps GPU-composited implementation in **WinUI 3 (`Microsoft.UI.Composition`)**.

## 1. Visual Principles & Invariants

* **Zero Visual Clutter:** Flat solid sage canvas (`--bg-canvas`). **No** concentric radar rings, **no** outer bloom/glow around the shield, and **no** glassmorphic card behind the crest.
* **GPU-Composited Only:** All motion uses composited transforms (`Opacity`, `Translation`, `Scale`, `TrimEnd`, gradient `Offset`, and `ScaleX`)—zero layout reflows during animation.
* **Dual Launch Behavior:**
  * **Fresh Launch (Cold Boot):** Plays full crest + wordmark + shimmer, then reveals and fills the minimal 3px loading bar before handing off to the main console.
  * **Reopen (Warm Launch / Restore):** Hides the loading bar completely and hands off cleanly right after the shimmer completes.
  * **Headless `--startup` Mode:** Skips the splash overlay entirely when launching silently to the system tray.
* **Theme-Aware:** Automatically matches AegisX's active **Dark** or **Light** Solid Sage theme tokens.

## 2. Design Tokens (Dark & Light Themes)

| Token | Dark Theme (`#191E1A`) | Light Theme (`#F5F7F3`) | Usage |
| ----- | ----- | ----- | ----- |
| `BgCanvas` | `#191E1A` | `#F5F7F3` | Splash background |
| `TextPrimary` | `#EDF2EE` | `#1B231E` | `"Aegis"` wordmark glyphs |
| `Accent` | `#91B69A` | `#71977F` | `"X"` glyph, inner shield hairline, X stroke 2 |
| `ShieldFill` | `rgba(145, 182, 154, 0.12)` | `rgba(113, 151, 127, 0.13)` | Soft inner shield fill |
| `ShieldStroke` | `#91B69A` | `#5F856D` | Outer shield perimeter stroke |
| `ShieldX` | `#EDF2EE` | `#1B231E` | Interlocking X stroke 1 |
| `RailTrack` | `rgba(237, 242, 238, 0.09)` | `rgba(27, 35, 30, 0.09)` | 3px loading bar track |
| `RailFillStart` | `#7CA486` | `#7EA38B` | Loading bar gradient start |
| `RailFillEnd` | `#B6D8BE` | `#557B64` | Loading bar gradient end |
| `ParticleRgb` | `145, 182, 154` | `113, 151, 127` | Drifting ambient sage particles |

## 3. Layer Hierarchy & Exact Geometry

### Layer Stack (Bottom → Top)

1. **App Shell (`MainWindow` Content):** Starts at `Opacity = 0`; fades in during hand-off.
2. **Splash Overlay (`SplashLayer`):** Full-window solid `BgCanvas` (`IsHitTestVisible = true` until exit).
   * **Particle Canvas (`ParticleLayer`):** Full-window drifting sage particles (`IsHitTestVisible = false`).
   * **Centered Core (`SplashCore`):** Vertical stack, centered horizontally & vertically, `Spacing = 22px`:
     1. **Shield Crest (`92 × 102` DIPs)**
     2. **Wordmark Stage (`AegisX`)** + pixel-aligned **Shimmer Overlay**
     3. **Minimal Boot Rail** (`Height = 3px`, full corner radius `1.5px`, `Visibility = Collapsed` on Reopen)

### Precision Shield Crest Geometry (`ViewBox: 0 0 92 102`)

1. **Soft Inner Fill Path:**
   * `Data`: `M46 7 L81 20.5 V49.5 C81 72.5 65.8 88.2 46 95 C26.2 88.2 11 72.5 11 49.5 V20.5 Z`
   * `Fill`: `ShieldFill`
2. **Inner Hairline Contour:**
   * `Data`: `M46 13.5 L74.5 24.6 V49.2 C74.5 68.5 61.9 81.9 46 88 C30.1 81.9 17.5 68.5 17.5 49.2 V24.6 Z`
   * `Stroke`: `Accent` at `0.28` opacity, `StrokeThickness = 1.25`, approximate path length `220`
3. **Outer Shield Perimeter:**
   * `Data`: `M46 7 L81 20.5 V49.5 C81 72.5 65.8 88.2 46 95 C26.2 88.2 11 72.5 11 49.5 V20.5 Z`
   * `Stroke`: `ShieldStroke`, `StrokeThickness = 2.5`, `LineCap = Round`, `LineJoin = Round`, approximate path length `280`
4. **Interlocking Geometric X:**
   * **Stroke 1:** Line `(34, 36.5) → (58, 61.5)`, `Stroke = ShieldX`, `StrokeThickness = 3.1`, `LineCap = Round`, path length `~35` (dash `38`)
   * **Stroke 2:** Line `(58, 36.5) → (34, 61.5)`, `Stroke = Accent`, `StrokeThickness = 3.1`, `LineCap = Round`, path length `~35` (dash `38`)

### Wordmark Typography

* **Font:** `Plus Jakarta Sans` (fallback: `Segoe UI Variable Display` / `Segoe UI`)
* **Size:** `36px`, **Weight:** `ExtraBold (800)`, **Line Height:** `1.1`, **Letter Spacing:** `-0.025em`, **Kerning:** disabled (`kern = 0`) so base glyphs and shimmer overlay align pixel-for-pixel.
* **Glyph Split:** `A` `e` `g` `i` `s` (`TextPrimary`) + `X` (`Accent`, `MarginLeft = 0.5px`).

## 4. Master Choreography Timeline (`speed = 1.0`)

All durations and delays scale linearly by `speedMultiplier` (`0.74` Snappy, `1.0` Smooth, `1.36` Cinematic).

| Phase | Element | Start (s) | Duration (s) | Easing Curve | Animated Properties |
| ----- | ----- | ----- | ----- | ----- | ----- |
| **1. Particles** | `ParticleLayer` | `0.00` | `0.95` | `EaseOutCubic` | Global `introFade: 0 → 1` |
| **2. Crest** | `CrestContainer` | `0.06` | `1.04` | `cubic-bezier(0.16, 1, 0.3, 1)` | `Opacity: 0→1`, `TranslateY: 14→0`, `Scale: 0.93→1.0` |
| **2. Crest** | `OuterShieldStroke` | `0.10` | `0.92` | `cubic-bezier(0.32, 0.04, 0.14, 1)` | `TrimEnd: 0 → 1` (dash `280 → 0`) |
| **2. Crest** | `InnerHairlineStroke` | `0.22` | `0.86` | `cubic-bezier(0.26, 0.06, 0.16, 1)` | `TrimEnd: 0 → 1` (dash `220 → 0`) |
| **2. Crest** | `ShieldFill` | `0.36` | `0.78` | `cubic-bezier(0.16, 1, 0.3, 1)` | `Opacity: 0 → 1` |
| **2. Crest** | `XStroke1` (`\`) | `0.38` | `0.76` | `cubic-bezier(0.32, 0.04, 0.14, 1)` | `TrimEnd: 0 → 1`; `Opacity: 0 → 1` over first `12%` |
| **2. Crest** | `XStroke2` (`/`) | `0.54` | `0.76` | `cubic-bezier(0.32, 0.04, 0.14, 1)` | `TrimEnd: 0 → 1`; `Opacity: 0 → 1` over first `12%` |
| **3. Wordmark** | Char `A` | `0.46` | `0.78` | `cubic-bezier(0.16, 1, 0.3, 1)` | `TranslateY: +110%→0`, `Scale: 0.96→1`, `Opacity: 0→1` (by `55%`), `Blur: 6px→0` (by `55%`) |
| **3. Wordmark** | Char `e` | `0.525` | `0.78` | `cubic-bezier(0.16, 1, 0.3, 1)` | Same as `A` (`+65ms` stagger) |
| **3. Wordmark** | Char `g` | `0.59` | `0.78` | `cubic-bezier(0.16, 1, 0.3, 1)` | Same as `A` (`+65ms` stagger) |
| **3. Wordmark** | Char `i` | `0.655` | `0.78` | `cubic-bezier(0.16, 1, 0.3, 1)` | Same as `A` (`+65ms` stagger) |
| **3. Wordmark** | Char `s` | `0.72` | `0.78` | `cubic-bezier(0.16, 1, 0.3, 1)` | Same as `A` (`+65ms` stagger) |
| **3. Wordmark** | Char `X` (Accent) | `0.79` | `0.84` | `cubic-bezier(0.16, 1, 0.3, 1)` | Same as `A` (`+70ms` deliberate beat, `0.84s` settle) |
| **4. Shimmer** | `WordmarkShimmer` (Dark) | `1.04` | `1.82` | `cubic-bezier(0.42, 0, 0.58, 1)` | Gradient sweeps left→right (`100%→0%`); `Opacity: 0 → 1 (24%..76%) → 0` |
| **4. Shimmer** | `WordmarkShimmer` (Light) | `1.04` | `2.08` | `cubic-bezier(0.37, 0, 0.63, 1)` | Gradient sweeps left→right (`100%→0%`); `Opacity: 0 → 0.96 (30%..70%) → 0` |
| **5. Boot Rail** | `BootRailWrap` *(Fresh only)* | `2.38` | `0.60` | `cubic-bezier(0.16, 1, 0.3, 1)` | `Opacity: 0 → 1`, subtle settle |
| **5. Boot Rail** | `BootRailFill` *(Fresh only)* | `2.48` | `1.32` | `EaseInOutQuart` | `ScaleX: 0 → 1` (origin: Left Center) |
| **6. Hand-Off** | `SplashLayer` | `4.06` *(Fresh)* / `3.02` *(Reopen)* | `0.68` | `cubic-bezier(0.16, 1, 0.3, 1)` | `Opacity: 1 → 0`, `IsHitTestVisible = false`, `SplashCore.TranslateY: 0 → -6px` |
| **6. Hand-Off** | `AppShell` & Cards | Same as above | `0.68` | `cubic-bezier(0.16, 1, 0.3, 1)` | `AppShell.Opacity: 0 → 1`; Dashboard cards `TranslateY: 12→0` staggered (`+80ms`, `+150ms`, `+220ms`, `+280ms`) |

## 5. Shimmer Gradient Specification (Glyph-Clipped)

Both themes use a `106deg` tilted neutral white specular beam (`background-size: 300% 100%`) clipped strictly to the `AegisX` letterforms.

### Dark Mode Shimmer (`37% → 63%` Gaussian-Feathered Beam)

* **Filter:** Subtle `DropShadow(0, 0, blur: 4px, rgba(255, 255, 255, 0.58))`
* **Stops:**
  * `0%` – `37%`: `transparent`
  * `40.5%`: `rgba(255,255,255, 0.12)`
  * `44.0%`: `rgba(255,255,255, 0.46)`
  * `47.0%`: `rgba(255,255,255, 0.84)`
  * `48.8%`: `rgba(255,255,255, 0.98)`
  * `50.0%`: `rgba(255,255,255, 1.00)`
  * *(Mirrored symmetrically through `63%` → `100%` transparent)*

### Light Mode Shimmer (`32% → 68%` Ultra-Smooth Bell-Curve Sheen)

* **Filter:** `None` (prevents haloing over light sage canvas)
* **Stops:**
  * `0%` – `32%`: `transparent`
  * `35.5%`: `rgba(255,255,255, 0.02)`
  * `39.0%`: `rgba(255,255,255, 0.07)`
  * `42.5%`: `rgba(255,255,255, 0.16)`
  * `45.5%`: `rgba(255,255,255, 0.28)`
  * `47.8%`: `rgba(255,255,255, 0.40)`
  * `49.2%`: `rgba(255,255,255, 0.49)`
  * `50.0%`: `rgba(255,255,255, 0.52)`
  * *(Mirrored symmetrically through `68%` → `100%` transparent)*

## 6. Full-Window Particle Engine Physics

* **Particle Count:** `Clamp(Round((Width * Height) / 11500), 46, 78)`
* **Per-Particle Properties:**
  * `depth`: `0.42 + rand() * 0.88`
  * `vx`: `(rand() - 0.5) * 7.5 * depth` (px/sec)
  * `vy`: `(-3.2 - rand() * 8.5) * depth` (upward drift, px/sec)
  * `swayAmp`: `(3.5 + rand() * 6.5) * depth`, `swaySpeed`: `0.38 + rand() * 0.55`, `swayPhase`: `0..2π`
  * `radius`: `(1.0 + rand() * 1.9) * depth`
  * `baseAlpha`: `0.12 + rand() * 0.30`
  * `twinkleSpeed`: `0.55 + rand() * 1.15`, `phase`: `0..2π`
* **Per-Frame Update (`dt` clamped to `[0.001s, 0.05s]`):**
  * `x += (vx + cos(t * swaySpeed + swayPhase) * swayAmp) * dt`
  * `y += vy * dt`
  * **Seamless Wraparound:** Wrap at `-12px` / `Width + 12px` and `-12px` / `Height + 12px`.
  * **Edge Feathering:** Soft linear fade within `42px` of all four window edges (`edgeFade = edgeX * edgeY`).
  * **Final Alpha:** `baseAlpha * (0.64 + 0.36 * sin(t * twinkleSpeed + phase)) * introFade * edgeFade * splashOpacityFactor`
* **Shutdown:** Stop the render loop (`CompositionTarget.Rendering` / `CanvasAnimatedControl`) completely once `splashOpacityFactor <= 0.005` so idle CPU/GPU usage is `0%`.

## 7. WinUI 3 (`Microsoft.UI.Composition`) Implementation Guide

* **Shield Crest:** Render using `ShapeVisual` + `CompositionSpriteShape` with `CompositionPathGeometry` (`TrimEnd` animated via `ScalarKeyFrameAnimation` using `Compositor.CreateCubicBezierEasingFunction`).
* **Wordmark Reveal:** Split `"AegisX"` into 6 `TextBlock` elements inside a clipped container (`Clip` or `Canvas`), animating each `Visual.Translation`, `Visual.Scale`, and `Visual.Opacity` via `Microsoft.UI.Composition`.
* **Glyph-Clipped Shimmer:** Use a `CompositionMaskBrush` where `Mask` is a `CompositionVisualSurface` of the `"AegisX"` `TextBlock` and `Source` is an animated `CompositionLinearGradientBrush` (angled at `106°`) sweeping across the text bounds.
* **Particles:** Render on a lightweight `Canvas` / `CompositionTarget.Rendering` loop (or pure `ShapeVisual` / `SpriteVisual` pool with zero extra NuGet packages) and dispose/detach the render hook immediately after hand-off.
* **Daemon Sync:** On Fresh Launch, the boot rail smoothly finishes at `4.06s` (or accelerates cleanly once `AegisX.Daemon` connects, without cutting off the crest + shimmer beat).