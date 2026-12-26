# Vector OSINT Design Rules

Version: 1.0.0

## Palette (Graphite & Cobalt)

Dark theme (default):
- Background deep: `#0F1115`
- Surface: `#15181F`
- Card: `#1B1F28`
- Elevated: `#232834`
- Border: `#262C38`
- Accent: `#3B82F6` and `#60A5FA`
- Text primary: `#F1F5F9`
- Text secondary: `#A0A8B8`
- Text muted: `#7E8698`

Light theme:
- Background deep: `#F1F5F9`
- Surface / Card: `#FFFFFF`
- Elevated: `#F8FAFC`
- Border: `#CBD5E1`
- Accent: `#2563EB`
- Text primary: `#0F172A`
- Text secondary: `#475569`
- Text muted: `#64748B`

## Visual Signature

- Custom V-Reticle geometric mark (`VectorLogoGeo` in `App.xaml`), no generic hexagon or stock icon packs.
- One sharp top-right corner on cards (`CornerRadius="8,2,8,8"`).
- Crisp 1px hairline borders, no gradients, no glow, no decorative emojis.

## Motion

- 160ms `CubicEase` (`EaseOut`) settle on splash progress and page navigation.
- No bounce or overshoot.
- All motion is disabled when `AppSettings.ReduceMotion` or Windows `ClientAreaAnimation` is off.

## Custom Controls and Exceptions (P4INZ_RULES #1)

- Modal alerts and confirmations use `VectorDialog` (`Vector/VectorDialog.cs`) instead of OS `MessageBox`.
- Temporary exception: `SaveFileDialog` in `ScanPage.xaml.cs` remains until a custom file picker is implemented.
