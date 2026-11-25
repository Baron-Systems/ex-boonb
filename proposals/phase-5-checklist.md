# Phase 5 — requirements checklist (approved plan, 2026-11-25)

Status legend: ☐ open · ☑ done (evidence in the delivery report).

- ☑ One Caddy proxy per server (official image, digest-pinned), the only one publishing 80/443; minimal capabilities.
- ☑ Set Domain: primary = site name; optional www (redirect); Let's Encrypt or internal certificate; Frappe host_name.
- ☑ DNS check before Let's Encrypt; refuse with the records to create; nothing changed.
- ☑ Ports 80/443 busy → refuse naming the user; never stop services. ufw active without 80/443 → warning only.
- ☑ Proxy joins only the networks of sites with a domain; leaves on Remove Domain; site isolation unchanged.
- ☑ caddy validate before reload; a refused configuration is rolled back.
- ☑ Remove Domain → tunnel only; Remove Site removes its domain; proxy and HTTPS survive a reboot.
- ☑ Optional baron.acme.email.
- ☑ Tests: helper Python, unit, VM (internal certificate; DNS refusal with real public DNS), targeted regression (vm4d0).
- ☐ Real Let's Encrypt: needs a real server + domain — not testable on the VM; to be done later with the user's approval.
- ☑ Docs (docs/domains.md, docs/baron-helper.md), CHANGELOG, README; commit, tag, VSIX, SHA256, proof.

## Evidence (2026-11-25)
- VM `npm run test:vm5` (baron-test-build, clean snapshot): **7/7**. Notes: `test/vm/last-run-notes-5.txt`.
  - Port 80 busy (docker-proxy) → refused before any approval.
  - Let's Encrypt with real public DNS → refused, with the record to create (server address only).
  - HTTPS (Caddy Local Authority), 308 http→https, 301 www, assets, socket.io, Administrator login.
  - Two domains routed to their own sites; the proxy joins only those networks.
  - Remove Domain → TLS refused for that name, the other site unaffected, the tunnel works.
  - Reboot → HTTPS back.
  - Site removal → its domain removed.
- Targeted regression: vm4d0 14 (helper 1.5.0 sha `4800ab64…bd75`). Other phases untouched.
- Local: helper Python 42, unit 485, integration 40, lint clean.
- Found on the VM and fixed: the DNS explanation listed Docker bridge addresses; only the server's own interfaces are
  shown now.

## 0.8.1-5 (after the Phase 5 review, 2026-11-25)
- DNS check: EVERY A/AAAA record must be the server's (a stray AAAA made Let's Encrypt fail); the explanation names the records to remove.
- Certificate expiry and issuer in the tree and in Show Site Status (warning under 14 days; "not issued yet").
- Tests: unit 488, local integration 40, VM Phase 5 suite 7/7. Helper unchanged (1.5.0) → vm4d0 not needed.
