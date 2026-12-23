# Security and responsible-use notes

NetProbe is intended for authorised network discovery and assessment.

- Obtain explicit written permission and define targets, timing, rate limits, and excluded systems before scanning.
- Do not use the tool to evade monitoring, bypass access controls, or scan third-party infrastructure without authorisation.
- Run with ordinary user privileges where possible. Elevation should be limited to features that require raw packet access.
- Treat generated reports as sensitive assessment data.
- Validate findings independently. Port-number-based labels and risk annotations are indicators, not vulnerability confirmation.
- Use conservative concurrency and timeouts on production or fragile networks.

Report suspected security issues in this repository through a private channel rather than publishing sensitive target data in a public issue.
