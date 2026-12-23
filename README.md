# WP Shield Hardener

Lightweight WordPress security hardening and firewall plugin protecting against brute-force attacks, user enumeration, and common exploit vectors.

## Features
- **Brute-Force IP Login Lockout:** Tracks failed login attempts per IP and enforces temporary lockouts.
- **User Enumeration & XML-RPC Protection:** Blocks unauthenticated REST API user enumeration (`/wp-json/wp/v2/users`), disables XML-RPC, and masks verbose login error messages.
- **Security HTTP Headers:** Outputs protective headers (`X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`).
- **Live Audit & Event Log:** Includes an admin security audit checklist and recent security event log.

## Installation
1. Upload `wp-shield-hardener.php` to `wp-content/plugins/wp-shield-hardener/` (or upload via WordPress Admin).
2. Activate **WP Shield Hardener** in **Plugins**.
3. Review the live audit checklist and lockout thresholds in the plugin dashboard.

## License
MIT License — Copyright (c) 2026 Tandle Saikiran.

## Author
**Tandle Saikiran** — [Portfolio](https://webzap.in/) · [LinkedIn](https://www.linkedin.com/in/tandlesaikiran/)
