# Vector OSINT Design Rules

Version: 1.0.0

## Palette

- Background deep: `#111116`
- Surface card: `#17171E`
- Elevated surface: `#1E1E28`
- Hairline border: `#22222E`
- Primary accent: `#7C5CFC` and `#A78BFA`
- Text primary: `#F1F0F7`
- Text secondary: `#8B8A9B`
- Text muted: `#4E4D5E`

## Layout and Chrome

- Custom frameless window (`WindowStyle="None"`) with 1px hairline outer border.
- Fixed 220px left navigation sidebar, fluid content frame on the right.
- Typography: system UI sans for labels and body, `Cascadia Mono` / `Consolas` for targets, hashes, and timestamps.
- No gradients, no glow, no bounce animations, and no decorative emojis.

## Custom Controls and Exceptions (P4INZ_RULES #1)

- Modal alerts and confirmations use `VectorDialog` (`Vector/VectorDialog.cs`) instead of OS `MessageBox`.
- Temporary exception: `SaveFileDialog` in `ScanPage.xaml.cs` remains until a custom file picker is implemented.
- Reduce motion is controlled by `AppSettings.ReduceMotion` and respects the Windows `ClientAreaAnimation` setting.
