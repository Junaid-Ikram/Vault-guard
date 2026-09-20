---
name: Cyber Vault
colors:
  surface: '#0f131d'
  surface-dim: '#0f131d'
  surface-bright: '#353944'
  surface-container-lowest: '#0a0e18'
  surface-container-low: '#171b26'
  surface-container: '#1c1f2a'
  surface-container-high: '#262a35'
  surface-container-highest: '#313540'
  on-surface: '#dfe2f1'
  on-surface-variant: '#bcc9cd'
  inverse-surface: '#dfe2f1'
  inverse-on-surface: '#2c303b'
  outline: '#869397'
  outline-variant: '#3d494c'
  surface-tint: '#4cd7f6'
  primary: '#4cd7f6'
  on-primary: '#003640'
  primary-container: '#06b6d4'
  on-primary-container: '#00424f'
  inverse-primary: '#00687a'
  secondary: '#adc6ff'
  on-secondary: '#002e6a'
  secondary-container: '#0566d9'
  on-secondary-container: '#e6ecff'
  tertiary: '#4edea3'
  on-tertiary: '#003824'
  tertiary-container: '#1bbd85'
  on-tertiary-container: '#00452e'
  error: '#ffb4ab'
  on-error: '#690005'
  error-container: '#93000a'
  on-error-container: '#ffdad6'
  primary-fixed: '#acedff'
  primary-fixed-dim: '#4cd7f6'
  on-primary-fixed: '#001f26'
  on-primary-fixed-variant: '#004e5c'
  secondary-fixed: '#d8e2ff'
  secondary-fixed-dim: '#adc6ff'
  on-secondary-fixed: '#001a42'
  on-secondary-fixed-variant: '#004395'
  tertiary-fixed: '#6ffbbe'
  tertiary-fixed-dim: '#4edea3'
  on-tertiary-fixed: '#002113'
  on-tertiary-fixed-variant: '#005236'
  background: '#0f131d'
  on-background: '#dfe2f1'
  surface-variant: '#313540'
typography:
  headline-xl:
    fontFamily: Space Grotesk
    fontSize: 40px
    fontWeight: '700'
    lineHeight: 48px
    letterSpacing: -0.03em
  headline-xl-mobile:
    fontFamily: Space Grotesk
    fontSize: 30px
    fontWeight: '700'
    lineHeight: 38px
    letterSpacing: -0.02em
  headline-lg:
    fontFamily: Space Grotesk
    fontSize: 28px
    fontWeight: '600'
    lineHeight: 36px
    letterSpacing: -0.02em
  headline-md:
    fontFamily: Space Grotesk
    fontSize: 22px
    fontWeight: '600'
    lineHeight: 30px
    letterSpacing: -0.01em
  body-lg:
    fontFamily: Geist
    fontSize: 16px
    fontWeight: '400'
    lineHeight: 24px
  body-md:
    fontFamily: Geist
    fontSize: 14px
    fontWeight: '400'
    lineHeight: 20px
  body-sm:
    fontFamily: Geist
    fontSize: 12px
    fontWeight: '400'
    lineHeight: 18px
  label-lg:
    fontFamily: JetBrains Mono
    fontSize: 14px
    fontWeight: '500'
    lineHeight: 20px
    letterSpacing: 0.02em
  label-md:
    fontFamily: JetBrains Mono
    fontSize: 12px
    fontWeight: '500'
    lineHeight: 16px
    letterSpacing: 0.04em
  label-sm:
    fontFamily: JetBrains Mono
    fontSize: 10px
    fontWeight: '600'
    lineHeight: 14px
    letterSpacing: 0.06em
rounded:
  sm: 0.25rem
  DEFAULT: 0.5rem
  md: 0.75rem
  lg: 1rem
  xl: 1.5rem
  full: 9999px
spacing:
  gutter: 1rem
  gutter-mobile: 0.75rem
  margin: 1.5rem
  margin-mobile: 1rem
  space-xs: 0.25rem
  space-sm: 0.5rem
  space-md: 1rem
  space-lg: 1.5rem
  space-xl: 2rem
---

## Brand & Style

This design system targets security-conscious professionals, digital nomads, and tech-forward users requiring absolute peace of mind without bureaucratic friction. The UI communicates impenetrable cryptographic defense paired with frictionless velocity. 

The aesthetic is a synthesis of **Dark-Mode Glassmorphism** and **High-Tech Precision Minimalism**. It relies on deep obsidian backdrops, layered translucent card stacks evoking digital vault cards, and energized bioluminescent edge-glows directly referencing the multi-layered dynamic ribbon and shield identity. The visual tone is guarded yet fluid, elite, and intensely reliable.

## Colors

The palette is engineered around high-contrast illumination over deep void layers:

- **Primary (`#06B6D4` - Electric Cyan):** Used for focal interactive touchpoints, biometric scans, active indicator lights, and key validation elements.
- **Secondary (`#3B82F6` - Azure Blue):** Represents encryption depth, card stack layers, and primary container accents.
- **Tertiary (`#10B981` - Emerald Mint):** Used for "Encrypted", "Passkey Active", "Zero-Knowledge Verified", and overall health/safety status badges.
- **Neutral (`#0B0F19` - Deep Obsidian Canvas):** Provides maximum OLED depth, accented by container shades at `#111827` (Charcoal Slate) and `#1E293B` (Elevated Vault Plate).

Gradients interpolate smoothly from Cyan (`#06B6D4`) through Azure (`#3B82F6`) to Emerald (`#10B981`) along 135-degree dynamic vectors to simulate active data pipelines.

## Typography

The typographic hierarchy combines geometric rigor with technical clarity:

- **Headlines (`Space Grotesk`):** Delivers a contemporary, angular, cybernetic presence with wide apertures and modern proportions.
- **Body (`Geist`):** Engineered for ultra-precise readability on mobile OLED screens, neutral rendering, and high information density.
- **Labels & Secret Data (`JetBrains Mono`):** Applied to password masks, 2FA codes, seed phrases, cipher digests, and micro-metrics. Monospacing ensures character distinction (e.g., zero vs. O, uppercase I vs. lowercase l).

## Layout & Spacing

The layout is built for fluid touch ergonomics on handheld mobile devices, expanding systematically into compact tablet viewports:

- **Mobile Canvas:** Utilizes a fluid 4-column structure with `1rem` edge margins and `0.75rem` gutters. Touch targets adhere to a strict minimum 48px baseline.
- **Vault Grid:** Cards conform to nested flex columns with dynamic gaps (`space-md` on standard lists, `space-sm` for stacked sub-items).
- **Rhythm:** An 8pt base grid dictates all component alignments and offsets, guaranteeing visual balance across dense password lists, card stacks, and credential inspection sheets.

## Elevation & Depth

Visual depth is achieved through layered frosted glass and luminous edge-lighting rather than heavy murky drop shadows:

- **Base Layer (Vault Floor):** `#0B0F19` solid background with occasional radial gradients of low-opacity azure (`rgba(59, 130, 246, 0.08)`).
- **Surface Level 1 (Vault Cards):** Background `#111827` at 75% opacity, paired with `backdrop-filter: blur(16px)` and a subtle `1px` border of `rgba(255, 255, 255, 0.08)`.
- **Surface Level 2 (Modals & Action Sheets):** Background `#1E293B` at 85% opacity, `backdrop-filter: blur(24px)`, framed with a hairline perimeter of `rgba(6, 182, 212, 0.25)` to create an active containment field.
- **Phosphor Ambient Glow:** Critical interactive controls project a subtle cyan bloom: `0px 4px 20px rgba(6, 182, 212, 0.35)`.

## Shapes

The geometry reflects the sculpted, sweeping contours of the logo ribbon. Roundedness level 2 delivers consistent 0.5rem (`8px`) corners for atomic controls, scaling up to `1rem` (`16px`) for primary cards and credentials, and `1.5rem` (`24px`) for bottom modal sheets and master authentication containers. 

Pill geometries are reserved strictly for security status pills, quick tags, and floating biometric triggers.

## Components

### Buttons
- **Primary Cyber Action:** High-saturation gradient fill (`linear-gradient(135deg, #06B6D4, #3B82F6)`), crisp white text, `rounded-lg`, supported by a soft cyan-tinted glow on press.
- **Secondary Ghost:** Translucent slate fill (`rgba(30, 41, 59, 0.6)`), `1px` stroke in `rgba(59, 130, 246, 0.3)`, text in cyan.
- **Destructive/Revoke:** Dark crimson tint with `#EF4444` micro-stroke.

### Cards & Vault Stack
- Stacked translucent cards with `backdrop-blur(12px)`. In active state, the top card casts an inner highlight and an electric rim glow (`border-color: rgba(6, 182, 212, 0.4)`), echoing the layered cards of the brand icon.

### Input Fields & Secret Prompts
- Dark slate surface (`#111827`) with inset hairline borders.
- When focused, border snaps to Electric Cyan (`#06B6D4`) with a `0 0 12px rgba(6, 182, 212, 0.2)` outer ring.
- Sensitive values render automatically using `JetBrains Mono` and bullet masking dots with instant one-tap copy/reveal actions.

### Security Badges & Chips
- Capsule-shaped chips containing high-tech indicators (e.g., "AES-256 GCM", "Passkey Ready", "Breach Free").
- Pill structure styled with solid `10%` tertiary emerald fill (`rgba(16, 185, 129, 0.12)`), text in `#10B981`, and a breathing pulsing dot.

### Checkboxes & Biometric Switches
- Checkboxes use square-rounded forms (`4px` radius) with high-contrast electric checkmarks.
- Switches feature neon toggle thumbs that illuminate the pill track with an azure-to-emerald gradient when enabled.