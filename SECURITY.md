# Security policy

Please do not open a public issue for a security vulnerability.

Report it privately to the maintainer through the contact method on the repository profile, or use GitHub's private vulnerability reporting if it is enabled for the repository. Include the affected version, a reproduction, and the impact.

Supported versions are the latest release and the current `main` branch. Security fixes are backported only when practical.

Hubrise is designed for self-hosting. Keep it behind HTTPS, set `COOKIE_SECURE=true` (and `TRUST_PROXY=true` only when a single trusted proxy is in front), and keep `ALLOW_PRIVATE_ENDPOINTS=false` unless you intentionally need LAN endpoints.
