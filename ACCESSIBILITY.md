# Accessibility Statement — QorKV

QorKV is committed to making our developer tools, documentation, and embedded **QorKV Studio** web interface (`:9121/studio`) accessible to all users, including people with disabilities.

## Standards & Commitments
- **Web Interface (QorKV Studio & [qorkv.com](https://qorkv.com)):** We target **WCAG 2.1 Level AA** compliance, including semantic HTML landmarks, keyboard-only navigation, accessible labels (`aria-label` / `role`), and readable color contrast (≥ 4.5:1).
- **CLI & Protocol Output (`qorkv-server`, `qorkv-bench`):** Standard plain-text UTF-8 output compatible with screen readers and high-contrast terminal themes, without relying solely on color to convey errors or status.
- **Documentation:** Structured heading hierarchy, descriptive link text, and bilingual (`EN` / `TR`) documentation on `https://qorkv.com`.

## Known Limitations
- Complex real-time benchmark charts and SVG architecture diagrams may require accompanying text descriptions; we provide plain-text metrics and tabular equivalents alongside visual charts.

## Reporting Accessibility Barriers
If you encounter an accessibility issue in QorKV Studio, the CLI, or our documentation, please let us know so we can fix it promptly:
- Open an issue at **[github.com/qorkv/qorkv/issues](https://github.com/qorkv/qorkv/issues)** with the `documentation` or `help wanted` label.
- Or start a thread in **[GitHub Discussions](https://github.com/qorkv/qorkv/discussions)**.
