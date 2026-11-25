# Domains and HTTPS (Phase 5)

A site created in Phase 4e is reachable only through **Open Site** (an SSH tunnel). **Set Domain (HTTPS)…** makes it
public on its own domain with a certificate. The details of the proxy are in `docs/baron-helper.md` (section "Domains
and HTTPS").

## Before you start

1. **DNS:** create an **A record** for the site name pointing to the server's public address, at your DNS provider.
   - Add one for `www.<site>` too if you want www.
   - Wait until the records are visible.
   - The site name *is* the domain; it was chosen when the site was created.
2. **Ports:** the server must have ports **80 and 443 free**. If nginx or Apache already runs on the host, Baron refuses
   and names what holds the port. It never stops other services.
3. **Firewall:** if ufw is active, allow 80 and 443 (`ufw allow 80,443/tcp`). Baron only warns; it never changes the
   firewall.
4. Optional: set **`baron.acme.email`** in the settings to receive Let's Encrypt expiry notices.

## Set Domain (HTTPS)…

Right-click a ready site, then choose:

- **Names:** the domain only, or the domain and `www.<domain>` (www redirects to the domain).
- **Certificate:**
  - **Let's Encrypt** (recommended): public and renewed automatically. Baron first checks that the names point to this
    server, and otherwise shows which records are missing and changes nothing.
  - **Internal certificate:** from the proxy's own CA, for tests and private networks without public DNS. Browsers warn
    until the CA's root is trusted.

Then:
- The server's proxy (Caddy) is created on first use.
- The site is served at `https://<domain>`, and HTTP redirects to HTTPS.
- Frappe's `host_name` is set, so e-mails and links use the domain.
- **Open Site** now opens the domain.

**Remove Domain…** stops serving the site publicly. **Open Site** uses the SSH tunnel again.

## What stays the same

- Each site still has its own network. The proxy joins only the networks of sites that have a domain.
- Removing a site also removes its domain.
- After a server restart, the proxy and the sites come back by themselves.

## Measured on the test VM (internal certificate)

- HTTPS answered a few seconds after **Set Domain**.
- Two sites on two domains were each routed to their own site.
- HTTPS was back by itself after a reboot.
- Let's Encrypt was not tested on the VM, because it needs a real server with public DNS.
