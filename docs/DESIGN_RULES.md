# Vector OSINT Design Rules

Version: 2.0.0

## Palette (Zinc-Obsidian Dark / Slate Light)

Dark theme (default):
- Background deep: `#09090B`
- Surface: `#0C0D12`
- Card: `#111217`
- Elevated: `#181920`
- Hover: `#23252E`
- Border: `#27272A`
- Border strong: `#3F3F46`
- Signal blue: `#3B82F6`
- Text primary: `#F4F4F5`
- Text secondary: `#B4B4BE`
- Text muted: `#8E8E98`

Light theme:
- Background deep: `#F1F5F9`
- Surface / Card: `#FFFFFF`
- Elevated: `#F8FAFC`
- Hover: `#E2E8F0`
- Border: `#CBD5E1`
- Border strong: `#94A3B8`
- Signal blue: `#2563EB`
- Text primary: `#09090B`
- Text secondary: `#3F3F46`
- Text muted: `#52525B`

## Visual Signature

- Custom V-Reticle geometric mark (`VectorLogoGeo` in `App.xaml`).
- One sharp top-right corner on cards (`CornerRadius="8,2,8,8"`).
- Crisp 1px hairline borders, tabular numerals on scores/counts/timings, no gradients, no glow, no decorative emojis.

## Motion

- 160ms `CubicEase` (`EaseOut`) settle on splash progress and page navigation.
- No bounce or overshoot.
- All motion is disabled when `AppSettings.ReduceMotion` or Windows `ClientAreaAnimation` is off.

## Custom Controls (P4INZ_RULES #1)

- Zero OS-native UI controls: custom `ControlTemplate`s for `ComboBox`, `ComboBoxItem`, `CheckBox`, `ScrollBar`, `ToolTip`, and `ContextMenu` in `Vector/App.xaml`.
- Custom `VectorDialog` (`Vector/VectorDialog.cs`) replaces OS `MessageBox`.
- Custom `VectorSaveDialog` (`Vector/VectorSaveDialog.cs`) replaces OS Open/Save dialogs.
- Custom `IocPivotDialog` and `DriftAlertWindow` (`Vector/TrayService.cs`) replace WinForms popups and balloon notifications.
