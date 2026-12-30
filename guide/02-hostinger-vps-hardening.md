# 02 — Hostinger VPS Provisioning & Hardening

Most VPS breaches and spam-blocklist disasters happen in the first 48 hours of a server's life, before the operator finishes configuring SSH, firewalls, and reverse DNS. This chapter walks through our exact two-stage Ubuntu 24.04 hardening flow on Hostinger—including three subtle traps we caught in live audits.

All scripts referenced here live ready-to-run in [`deploy/vps/`](../deploy/README.md).

---

## 1. Provision Ubuntu 24.04 & Set `PTR` / FCrDNS in Hostinger hPanel

Start with a clean **Ubuntu 24.04 LTS** image on Hostinger. Before configuring any mail container, get two provider-level facts straight:

1. **Hostinger owns your IPv4 `PTR` (Reverse DNS) record — NOT Cloudflare.**
   Cloudflare manages forward DNS (`A mail.example.com -> <VPS_IP>`), while your VPS provider owns the reverse `in-addr.arpa` zone (`PTR <VPS_IP> -> mail.example.com`).
   - In Hostinger **hPanel**, navigate to **VPS -> Overview / Networking -> PTR** and set the PTR hostname to `mail.example.com`.
   - Ensure forward and reverse DNS match 1:1 (Forward-Confirmed Reverse DNS, or **FCrDNS**). If `A` and `PTR` do not match, Gmail, Outlook, and Yahoo will throttle, spam-folder, or reject mail.
   - You can also inspect Hostinger VPS metadata via [`deploy/hostinger/hapi.mjs`](../deploy/hostinger/hapi.mjs).
2. **Keep hPanel's browser KVM / VNC console as your break-glass lifeline.**
   Once you lock down SSH and `nftables` (or later restrict port 22 to Tailscale), Hostinger's out-of-band browser KVM console lets you log in locally even if you misconfigure SSH or a firewall rule.
3. **Keep `nftables` on the host as your firewall source of truth.**
   Hostinger's hPanel offers an outer panel firewall. Keeping authoritative rules in on-host `nftables` (`table inet sovereign_mail`) means they are version-controlled, auditable over SSH, and verified by script. If you also turn on the panel firewall, mirror **only** inbound TCP `22, 25, 443` so it never conflicts with `nftables`.

---

## 2. Bootstrap SSH (Ed25519 Key-Only, No Root, No Passwords)

On first boot, install your local Ed25519 public key (never hardcode keys in scripts or git) using [`deploy/vps/post-install.sh`](../deploy/vps/post-install.sh):

```bash
SOVEREIGN_MAIL_SSH_PUBKEY="$(cat ~/.ssh/id_ed25519.pub)"
ssh root@<VPS_IP> "bash -s -- '$SOVEREIGN_MAIL_SSH_PUBKEY'" < deploy/vps/post-install.sh
```

Then run Stage A hardening ([`deploy/vps/harden.sh`](../deploy/vps/harden.sh)) to create a dedicated non-root sudo admin (e.g., `mailops`) and drop `/etc/ssh/sshd_config.d/00-sovereign-mail.conf`:

```sshconfig
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AuthenticationMethods publickey
MaxAuthTries 3
X11Forwarding no
AllowUsers mailops
```

Why `00-sovereign-mail.conf`? OpenSSH uses **first-match-wins** semantics, and `00-` sorts ahead of cloud-init's `50-cloud-init.conf`. Always confirm effective settings with `sudo sshd -T` before closing your existing root session, and verify you can open a **second** terminal via `ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP>`.

---

## 3. Trap #1: The Ubuntu 24.04 `fail2ban` Silent Zero-Match Bug

If you install `fail2ban` on Ubuntu 24.04 with a stock `[sshd]` jail, `systemctl status fail2ban` will look completely healthy—and ban **zero attackers forever**.

- **Root cause:** Default `fail2ban` `sshd` filters query systemd journal entries for `_SYSTEMD_UNIT=sshd.service`. On Ubuntu 24.04, the OpenSSH unit is named **`ssh.service`**, not `sshd.service`.
- **Exact fix (`/etc/fail2ban/jail.d/sovereign-mail.conf`):** Explicitly set `banaction = nftables`, `backend = systemd`, and `journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd`:

```ini
[sshd]
enabled = true
banaction = nftables
backend = systemd
# Ubuntu 24.04 names the unit ssh.service (sshd.service silently matches 0 log lines).
journalmatch = _SYSTEMD_UNIT=ssh.service + _COMM=sshd
maxretry = 5
findtime = 10m
bantime = 1h
```

Verify after restarting `fail2ban` that failed SSH probes actually increment the counter:

```bash
sudo fail2ban-client status sshd
```

---

## 4. Trap #2: Docker NAT Bypassing Host Firewalls (`nftables` + Port Stripping)

Setting `policy drop` on the `input` chain does **not** protect published Docker ports. Docker inserts DNAT rules in `prerouting` that route external traffic straight to containers via the **`forward`** chain—completely bypassing `input`.

We enforce defense-in-depth at **both** layers:

1. **In `nftables` (`/etc/nftables.conf`, `table inet sovereign_mail`):**
   - Replace *only* `table inet sovereign_mail` on reload (never run `nft flush ruleset` or `systemctl restart nftables`, which wipes Docker's NAT tables!).
   - `input` chain: `policy drop`, allowing only loopback, ICMP/ICMPv6, established/related, and TCP `{ 22, 25, 443 }`.
   - `forward` chain: drop any new external inbound packet on the public NIC (`eth0`) whose original destination port is not in `{ 25, 443 }`.
2. **In Docker Compose (`compose.yaml`):**
   - Never publish legacy mail ports **`465`, `587`, or `993`** at all. Because webmail uses JMAP internally and outbound mail relays through Amazon SES, Stalwart only needs `0.0.0.0:25:25` and `127.0.0.1:8080:8080`.

---

## 5. Trap #3: Outbound SMTP Egress Lock (SES-Only)

If any container or script on your VPS is ever compromised and tries to blast spam directly over port 25/465/587/2525, your VPS IP lands on Spamhaus/Barracuda in minutes.

Lock outbound SMTP in **both** `output` (host processes) and `forward` (Docker containers) inside `table inet sovereign_mail`:

```nft
table inet sovereign_mail {
  set ses_smtp4 { type ipv4_addr; flags interval; }
  set ses_smtp6 { type ipv6_addr; flags interval; }

  chain input {
    type filter hook input priority 0; policy drop;
    ct state established,related accept
    iif lo accept
    ip protocol icmp accept
    ip6 nexthdr icmpv6 accept
    tcp dport { 22, 25, 443 } accept
  }

  chain forward {
    type filter hook forward priority 0; policy accept;
    # Block Docker DNAT from exposing anything outside { 25, 443 } publicly
    iifname "eth0" ct state new ct original proto-dst != { 25, 443 } drop
    # Allow container outbound SMTP ONLY to Amazon SES regional IPs
    oifname "eth0" tcp dport { 25, 465, 587, 2525 } ip daddr @ses_smtp4 accept
    oifname "eth0" tcp dport { 25, 465, 587, 2525 } ip6 daddr @ses_smtp6 accept
    oifname "eth0" tcp dport { 25, 465, 587, 2525 } reject
  }

  chain output {
    type filter hook output priority 0; policy accept;
    # Allow host outbound SMTP ONLY to Amazon SES regional IPs
    oifname "eth0" tcp dport { 25, 465, 587, 2525 } ip daddr @ses_smtp4 accept
    oifname "eth0" tcp dport { 25, 465, 587, 2525 } ip6 daddr @ses_smtp6 accept
    oifname "eth0" tcp dport { 25, 465, 587, 2525 } reject
  }
}
```

Because AWS rotates SES SMTP endpoint IPs (`email-smtp.<region>.amazonaws.com`), run [`deploy/vps/ses-allow.sh`](../deploy/vps/ses-allow.sh) every 15 minutes via [`sovereign-mail-ses-allow.timer`](../deploy/vps/sovereign-mail-ses-allow.timer) and [`sovereign-mail-ses-allow.service`](../deploy/vps/sovereign-mail-ses-allow.service). The script **fails closed**—if DNS returns empty, it refuses to flush the existing IP sets so mail relay stays up.

---

## 6. Swap, Unattended Upgrades & Docker Engine

Stage A ([`deploy/vps/harden.sh`](../deploy/vps/harden.sh)) and Stage B ([`deploy/vps/host-setup.sh`](../deploy/vps/host-setup.sh)) also handle the unglamorous host basics that prevent 3 a.m. outages:

- **2 GB `/swapfile` (`chmod 0600`, persisted in `/etc/fstab`):** Prevents sudden OOM kills during container pulls or `restic` compression runs.
- **`unattended-upgrades`:** Enabled with `Update-Package-Lists "1"` and `Unattended-Upgrade "1"` so Ubuntu security patches land automatically.
- **Official Docker Engine + bounded logs (`/etc/docker/daemon.json`):** Uses the `local` log driver capped at `20m x 5` files per container, `live-restore: true`, and `userland-proxy: false`, plus creates the shared internal `frontdoor` Docker network.
- **Hostname & `/etc/hosts` OIDC loopback warning:** `host-setup.sh` sets the hostname to `mail.example.com` and maps `127.0.1.1 mail.example.com mail`—and explicitly warns you to pass `--ack-oidc-loopback` so you remember to include `extra_hosts: ["mail.example.com:host-gateway"]` on Bulwark in [Chapter 03](03-stalwart-and-bulwark-stack.md).

### Run Stage A & Stage B

```bash
# Stage A (as root, after post-install.sh placed your Ed25519 key)
ssh root@<VPS_IP> 'bash -s -- mailops' < deploy/vps/harden.sh

# Stage B (as non-root admin 'mailops')
scp -i ~/.ssh/id_ed25519 deploy/vps/host-setup.sh deploy/vps/ses-allow.sh \
  deploy/vps/sovereign-mail-ses-allow.service deploy/vps/sovereign-mail-ses-allow.timer \
  deploy/vps/check-ports.sh deploy/vps/inspect-security.sh mailops@<VPS_IP>:/tmp/

ssh -i ~/.ssh/id_ed25519 mailops@<VPS_IP> '
  sudo apt-get update -qq &&
  sudo apt-get install -y -qq gettext-base restic >/dev/null &&
  sudo install -d -m 0755 /opt/sovereign-mail-host &&
  sudo install -m 0755 /tmp/ses-allow.sh /tmp/check-ports.sh /tmp/inspect-security.sh /opt/sovereign-mail-host/ &&
  sudo bash /tmp/host-setup.sh mail.example.com mail-example --ack-oidc-loopback &&
  printf "SES_REGION=us-west-2\n" | sudo tee /etc/sovereign-mail/ses.env >/dev/null &&
  sudo chmod 0600 /etc/sovereign-mail/ses.env &&
  sudo install -m 0644 /tmp/sovereign-mail-ses-allow.service /tmp/sovereign-mail-ses-allow.timer /etc/systemd/system/ &&
  sudo systemctl daemon-reload &&
  sudo systemctl enable --now sovereign-mail-ses-allow.timer &&
  sudo /opt/sovereign-mail-host/ses-allow.sh us-west-2
'
```

---

## Chapter 02 Checklist

- [ ] Ubuntu 24.04 LTS provisioned on Hostinger; hPanel KVM console confirmed accessible.
- [ ] Hostinger hPanel `PTR` set to `mail.example.com` (matches `A mail.example.com`).
- [ ] Non-root admin user (`mailops`) logins work with Ed25519 key; `sudo sshd -T` confirms root & password auth disabled.
- [ ] `fail2ban-client status sshd` active with `banaction = nftables`, `backend = systemd`, and `_SYSTEMD_UNIT=ssh.service + _COMM=sshd`.
- [ ] `sudo nft list table inet sovereign_mail` shows `input` drop (allowing `{ 22, 25, 443 }`), `forward` guard, and populated `@ses_smtp4` / `@ses_smtp6` sets.
- [ ] `sovereign-mail-ses-allow.timer` active, 2 GB `/swapfile` active (`0600`), `unattended-upgrades` enabled, and Docker `frontdoor` network created.

Next: **[03 — Deploying the Stalwart + Bulwark + Caddy Stack](03-stalwart-and-bulwark-stack.md)**.
