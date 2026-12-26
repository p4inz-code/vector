# Contributing

Contributions to Vector OSINT are welcome.

1. Read [P4INZ_RULES.md](P4INZ_RULES.md) before making changes.
2. Fork the repository and create a branch from `main`.
3. Keep C# changes compatible with `GlobalUsings.cs` (do not add conflicting `using System.Windows.Controls;` statements).
4. Verify `dotnet build` in `Vector/` finishes with 0 errors and 0 warnings.
5. Verify Python syntax with `python -m py_compile` on modified modules.
6. Open a pull request describing what changed and how you tested it.
