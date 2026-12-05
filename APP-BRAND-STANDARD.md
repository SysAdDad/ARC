# SysAdDad application header standard

Reference: MYM header approved by the user. Apply this standard to ARC and future
application headers. Do not change existing apps outside an authorized release.

| Component | Display dimensions at 100% zoom |
| --- | --- |
| Ink logo tile | 166 × 86 CSS px |
| Visible app icon | 46 × 46 CSS px |
| App wordmark area | 91 × 34 CSS px |
| Icon to wordmark gap | 7 CSS px |
| Descriptor | 8.5 CSS px, one line |
| SysAdDad endorsement artwork | 78 × 21 CSS px |

Use actual approved artwork, preserve its aspect ratio, and normalize transparent
padding before scaling. Align the icon with the wordmark/descriptor group. Center
“by SysAdDad” underneath. Maintain the same sizes across light/dark themes and
screen widths; wrap surrounding header controls instead of shrinking the brand.
The tile uses #0b0f14. Use approved app-specific artwork and colors, not system-font
substitutes. Compare visible artwork bounds rather than just image element bounds.
Shared CSS variables in index.html define these sizes.

App wordmark accent: lavender #BC94E2, matching MYM. Keep lime for action
buttons and icon details; do not use lime for the final app-name letter.

Initials use close optical spacing; never stretch the lettering to fill its box.
Descriptor width should visually match the wordmark, with readable letter height.
