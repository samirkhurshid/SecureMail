# Release Notes — SecureMail v4.5.0 🛡️

**Release Version:** `v4.5.0`  
**Date:** November 28, 2026  
**Repository:** [samirkhurshid/SecureMail](https://github.com/samirkhurshid/SecureMail)  
**Author:** Samir Khurshid (@samirkhurshid)

---

## 🌟 Overview
SecureMail **v4.5.0** is a major milestone release delivering a completely reimagined user experience, pixel-perfect responsive optimization across all mobile and tablet viewports, dark mode porcelain glass harmonization, fluid tab and slider animations, symmetrical layout balancing, and critical security dependency upgrades.

---

## 🚀 Key Improvements & Changelog

### 1. 🎛️ Streamlined Scanner Architecture (`#page-scan`)
- **Eliminated Redundant Big Tiles**: Removed oversized, decorative dropzone boxes across Email, URL, and Attachment scanners.
- **Top-Level Input Focus**: Elevated the primary input field to the very top:
  - **Email Scanner**: Direct, spacious raw email / `.eml` textarea (`min-height: 220px`) with drag-and-drop file support.
  - **URL Scanner**: Sleek single-line input with leading global web vector icon.
  - **Attachment Scanner**: Cryptographic SHA-256 hash input with leading paperclip icon.
- **Optimized Action Bar Layout**: Reordered action buttons intuitively: `[Choose File]` is now placed before `[Clear]`, followed by `[Quick Scan]` and `[Deep Scan]`.
- **Frosted Glass Details Hints**: Added compact, informative hint badges below the action bar detailing supported formats (`.eml`, `.msg`, multi-part MIME, SHA-256) without cluttering the interface.

### 2. 📱 Deep Mobile & Smartphone Optimization (`320px` to `768px`)
- **Topbar Control Preservation**:
  - Restored circular aspect ratio for theme toggle and hamburger navigation buttons (`min-width: 38px; min-height: 38px; border-radius: 50%`).
  - Implemented responsive threat counter badge with progressive disclosure (`0 threats detected` on desktop → `0 threats` on tablet → `🔴 0` on compact mobile) to eliminate header overflow.
- **Segmented Scanner Switcher**:
  - Balanced 3-column `1fr 1fr 1fr` segmented tab switcher with adaptive labels (`Email`, `URL`, `Files` on small screens; `Scan Email`, `Scan URL/Link`, `Scan Attachment` on desktop).
  - Animated sliding backdrop indicator that moves smoothly beneath active tabs without overflowing parent containers.
- **Bento 2×2 Dashboard Grid**:
  - Restructured mobile metric cards into an ergonomic 2×2 grid layout.
  - Removed nested 24px + 28px double gutters for zero-waste edge padding on phones.
  - Fixed date-range dropdown wrapping (`📅 Last 7 days`).
- **Dynamic Mobile Result View**:
  - Removed desktop `min-height: 520px` constraint on mobile, allowing the **Scan Result** card to appear immediately below the input controls.

### 3. ⚖️ Symmetrical Dashboard & Isolated Scroll
- **Visual Grid Symmetry**: Symmetrically balanced the desktop layout so the **Recent Threats** card height matches the combined height of **Threat Breakdown** and **Quick Actions**.
- **Internal Scroll Container**: Removed awkward full-page scrolling; integrated a dedicated, custom-styled internal scroll container within the **Recent Threats** feed (`#dash-threat-list`) for seamless browsing through high scan volumes.

### 4. 🌙 Dark Mode Porcelain Glass Harmonization
- **Porcelain Glass Inputs**: Replaced stark, jarring `#ffffff` white backgrounds on dark mode text inputs (`#ta-url`, `#ta-ip`, `#hdr-input`, `#ta-drop`) with high-fidelity frosted acrylic glass (`rgba(10, 14, 24, 0.55)`).
- **Subtle Glass Borders & Focus Glow**: Form controls now feature 1.5px semi-transparent glass borders (`rgba(255, 255, 255, 0.12)`) and elegant indigo/purple accent glow (`#6366f1`).
- **Monospace Forensic Textarea**: Upgraded Email Header Forensics into an IDE-grade monospace inspector with syntax-ready readability in both light and dark modes.

### 5. ✨ Motion Design & Fluid Transitions
- **Sliding Tab Pill**: Integrated hardware-accelerated indicator sliding between Email, URL, and Attachment scanner tabs.
- **Glassmorphic Dissolving Topbar**: Replaced solid opaque topbar lines with a smooth 48px linear-gradient progressive blur that dissolves content as it scrolls underneath.

### 6. 🔒 Security & Dependency Hardening
- **CVE-2026-125396 Remediation**: Addressed Render security advisory regarding Ghostscript / Pillow ("Upload2Shell") by upgrading Pillow to `>=10.4.0` in all `requirements.txt` manifests.
- **Version Unification**: Synchronized version stamps (`v4.5.0`) across Frontend UI badges, topbar, sidebar, Executive PDF/HTML forensic report templates, Chrome/Edge extension manifests, and Python backend services.

---

## 📦 Commits & Artifacts
- `Frontend/index.html`: Version bumps, responsive media queries, frosted glass styling, tab slider animations.
- `Backend/app/services/`: Model and engine version docstrings updated to `v4.5-heuristic-ensemble`.
- `Backend/requirements.txt`: Pillow version bumped to `>=10.4.0`.
- `extension/manifest.json`: Manifest version bumped to `4.5.0`.
- `README.md`: Version badge updated to `4.5.0`.
