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

## Cloudflare (optional, 0.11.0)

If your domains are on Cloudflare, Set Domain can create the DNS records for you.

**Connect once: `Baron: Connect Cloudflare…`**
- Use a **Custom API token** with these permissions:
  - `Zone → DNS → Edit`
  - `Zone → Zone → Read`
  - `Zone → Zone Settings → Read`
- Limit it to your zones (Zone Resources).
- The token is checked against Cloudflare, then kept in the OS keychain (VS Code SecretStorage) **on this computer only**.
  It never reaches a server.
- All Cloudflare calls go from this computer to `api.cloudflare.com`.
- `Baron: Disconnect Cloudflare…` deletes the token from this computer.

**Set Domain with Cloudflare.** When the site name belongs to one of the token's zones, Set Domain first asks how the site is reached:

| Choice | What happens |
|---|---|
| DNS only (grey cloud), recommended | An `A` record for each public IPv4 of the server, and an `AAAA` record for each public IPv6. Visitors connect directly; Let's Encrypt works as usual |
| Proxied (orange cloud), Let's Encrypt only | The records are created as DNS only first. After the certificate is issued they are switched to Proxied, only when the zone's SSL/TLS mode is **Full (strict)** (or Full, with a warning). With Flexible/Off the records stay DNS only and Baron explains why: Flexible would loop between HTTP and HTTPS |
| Cloudflare Tunnel: no open ports | For servers behind NAT, without a public IP, or when the provider blocks ports. See below |
| I manage DNS myself | As before (the DNS check only) |

- **Before anything changes:** the plan is shown in the editor (create / already correct / conflicting) and needs your confirmation.
- **Conflicting records:** another A/AAAA address or a CNAME on the same name would break HTTPS. They are replaced only after you
  type the site name.
- **Nothing else is touched:** no other record in the zone, and no zone setting (the SSL mode is only read).
- **Marking:** records Baron creates carry the comment `baron-server-manager:<site>`. **Remove Domain** offers to delete exactly those.
- **Server behind NAT:** when the server has only private addresses (cloud instances, floating IPs), Baron asks for its public IP.
- **After creating records:** Baron waits (up to 3 minutes) until public resolvers (1.1.1.1, 8.8.8.8) see them, then requests the certificate.

## Cloudflare Tunnel (servers without public reachability)

For servers behind a router or NAT, without a public IP, or when ports 80/443 cannot be opened.

**Extra token permission:** `Account → Cloudflare Tunnel → Edit`.

**What Set Domain → "Cloudflare Tunnel" does:**
1. **The tunnel:** finds or creates one tunnel per server in the zone's Cloudflare account, named `baron-<server>-<id>`.
   Its routes are kept by Cloudflare (remotely managed).
2. **The connector:** the connector token is fetched from Cloudflare and sent to the server **on stdin**.
   - The helper runs `baron-tunnel` (cloudflared, pinned image, read-only, no capabilities, **no published port**). It dials out
     to Cloudflare.
   - The token is kept root-only in `/var/lib/baron/tunnel/token.env` (0600), so the connector reconnects after a reboot.
3. **The site:** the connector joins **this site's network only** (like the proxy), and Frappe's `host_name` becomes `https://<site>`.
4. **In Cloudflare:**
   - the route `<site> → http://baron-<slug>-frontend-1:8080`;
   - a proxied `CNAME <site> → <tunnel-id>.cfargotunnel.com` with Baron's comment.
5. **Conflicts:** other records on the name are replaced only after you type the site name.

- **HTTPS** is provided by Cloudflare. No router, firewall or Caddy change is needed, and Let's Encrypt is not used.
- **Remove Domain:**
  1. removes the site's route and its CNAME;
  2. disconnects the connector from the site network;
  3. when no site uses the tunnel any more, offers to stop the connector (the token is deleted on the server) and delete the tunnel in Cloudflare.
- **Monitoring:** an alert is raised when the connector is not running while sites are published through it.
