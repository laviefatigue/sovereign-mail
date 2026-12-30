# 06 — Encrypted Backups, Restore Drills & VPS Rebuild

An untested backup is a wish, not a backup. Because Stalwart stores mailboxes, indexes, and configuration in embedded **RocksDB**, naively copying files while the container is writing risks a corrupted, unbootable database.

Our solution costs **`$0/month`** using native `restic` (encrypted locally on the VPS and mirrored off-site to **Cloudflare R2** free tier up to 10 GB), completes in seconds, and proves itself automatically with a non-destructive restore drill.

---

## 1. Consistent Encrypted Nightly Backups (`backup.sh`)

[`deploy/templates/mail-stack/backup.sh`](../deploy/templates/mail-stack/backup.sh) runs nightly via systemd timer ([`sovereign-mail-backup.timer`](../deploy/templates/mail-stack/sovereign-mail-backup.timer) + [`sovereign-mail-backup.service`](../deploy/templates/mail-stack/sovereign-mail-backup.service)). Here is why every step matters:

1. **Zero `restic` cache warnings:** Ensures `/var/cache/restic` exists (`0700 root:root`) and sets `RESTIC_CACHE_DIR=/var/cache/restic` + `XDG_CACHE_HOME=/var/cache/restic`. Without this, systemd runs log missing-cache warnings on every job.
2. **Automatic 30-day log pruning:** Deletes rotated `stalwart.log.*` files older than 30 days so logs never fill the SSD.
3. **`0700` staging + `EXIT` trap guarantee:** Creates a root-only staging directory (`0700`) and registers an `EXIT` trap before touching any container:
   ```bash
   restart_mail() {
     if [ "${#RUNNING_MAIL[@]}" -gt 0 ]; then
       (cd "$P" && docker compose start "${RUNNING_MAIL[@]}" >/dev/null 2>&1 || true)
     fi
     rm -rf "$STAGE"
   }
   trap restart_mail EXIT
   ```
   Even if `tar` fails or disk fills up mid-run, the trap guarantees `stalwart` and `bulwark` **always** come back up and staging secrets are cleaned up.
4. **~10-second consistent pause:** Stops `stalwart` and `bulwark`, archives the clean RocksDB data volume into `stalwart-data.tar` (`chmod 0600`), and immediately starts both containers again. SMTP senders retry brief ~10s pauses automatically per RFC 5321—zero mail is lost.
5. **Archives project configs, secrets & front-door config:** Packs mail-stack `compose.yaml`, `config.json`, `certs/`, `secrets/`, and `.env` into `project-files.tar` (`chmod 0600`), and packs `/opt/projects/host-frontdoor/` (`Caddyfile`, `compose.yaml`, `.env`) into `host-frontdoor.tar` (`chmod 0600`) when present.
6. **Local + Cloudflare R2 encrypted `restic` push & prune:**
   - Encrypts with `/etc/sovereign-mail/restic-password` (`root:root 0600`)—**save a copy of this password in Bitwarden!** Without it, your off-site R2 backups are mathematically unreadable.
   - Pushes to local `/var/backups/sovereign-mail`, then mirrors to **Cloudflare R2** if `/etc/sovereign-mail/backup-r2.env` (`root:root 0600`) is present.
   - Applies disciplined retention on **both** repositories:
     ```bash
     restic forget --keep-daily 14 --keep-weekly 8 --keep-monthly 6 --prune
     ```

### Configuring Cloudflare R2 (`$0/month` up to 10 GB)
1. In Cloudflare Dashboard -> **R2 Object Storage**, create a private bucket (e.g., `example-mail-backups`).
2. Create a bucket-scoped R2 API Token with **Object Read & Write** limited strictly to that single bucket.
3. On the VPS, create `/etc/sovereign-mail/backup-r2.env` with `root:root` and `chmod 0600`:
   ```bash
   R2_RESTIC_REPOSITORY="s3:https://<cf-account-id>.r2.cloudflarestorage.com/example-mail-backups"
   AWS_ACCESS_KEY_ID="<r2-access-key-id>"
   AWS_SECRET_ACCESS_KEY="<r2-secret-access-key>"
   AWS_DEFAULT_REGION="auto"
   ```
   *(`backup.sh` explicitly refuses to run if `backup-r2.env` has any permission other than `600`.)*

---

## 2. Automated Non-Destructive Restore Drill (`restore-test.sh`)

Every backup run—and every verification pass—can be tested non-destructively using [`deploy/templates/mail-stack/restore-test.sh`](../deploy/templates/mail-stack/restore-test.sh):

- Extracts the latest `restic` snapshot into a temporary `mktemp -d` (`chmod 0700`) scratch folder with an `EXIT` cleanup trap.
- Verifies `stalwart-data.tar` is present and contains RocksDB's **`CURRENT`** manifest file, plus restored `config.json` in `project-files.tar` (and `Caddyfile` in `host-frontdoor.tar` when present).
- Never prints secret values and never disturbs live running containers.

Run the full automated backup verifier from your workstation:

```bash
node deploy/verify/check-backup.mjs \
  --host mailops@<VPS_IP> \
  --project mail-example \
  --require-r2
```

This proves in one command that:
- The latest local snapshot is `< 24h` old,
- Systemd journal contains zero `restic` cache warnings,
- The Cloudflare R2 off-site mirror is fresh,
- `restore-test.sh` succeeds with a valid RocksDB `CURRENT` manifest, and
- Stalwart remains healthy afterward.

---

## 3. Full-VPS Wipe & Rebuild Drill (Stateless Host Recovery)

Because **100% of durable state** lives inside `/opt/projects/*` and Docker named volumes mirrored nightly to Cloudflare R2, your Hostinger VPS is disposable. If the VPS is ever compromised, corrupted, or migrated to a new region/plan, rebuild cleanly in 6 steps:

1. **Reinstall clean Ubuntu 24.04 LTS** in Hostinger hPanel (or provision a replacement VPS).
2. **Immediately update DNS + Hostinger `PTR` if the IP changed:**
   - Update `A mail.example.com` in Cloudflare DNS to the new IPv4 address.
   - Immediately set Hostinger hPanel **VPS -> Networking -> PTR** to `mail.example.com`. *(Do not skip this—outbound/inbound mail reputation breaks immediately on a mismatched PTR!)*
3. **Run Stage A & Stage B hardening** ([Chapter 02](02-hostinger-vps-hardening.md)):
   - `post-install.sh` -> `harden.sh` -> `host-setup.sh` + `sovereign-mail-ses-allow.timer`.
4. **Restore `/etc/sovereign-mail/restic-password` and `/etc/sovereign-mail/backup-r2.env`** from Bitwarden (`root:root 0600`), install `restic`, and pull the latest encrypted snapshot from Cloudflare R2:
   ```bash
   set -a && source /etc/sovereign-mail/backup-r2.env && set +a
   export RESTIC_PASSWORD_FILE=/etc/sovereign-mail/restic-password
   export RESTIC_REPOSITORY="$R2_RESTIC_REPOSITORY"
   mkdir -p -m 0700 /tmp/restore
   restic restore latest --tag mail-example --target /tmp/restore
   ```
5. **Recreate `host-frontdoor` and `mail-example`:**
   - Restore `project-files.tar` into `/opt/projects/mail-example/` and enforce exact Gate 6 secret modes: `secrets/` at `root:2100 0750`, sole container-mounted `secrets/ses-smtp-password` at `root:2100 0640`, and host-only files inside `secrets/` (`stalwart-admin`, `bulwark-session-secret`, `ses-smtp-user`) plus `.env`, `/etc/sovereign-mail/*`, and `host-frontdoor/.env` strictly at `root:root 0600` (`/etc/sovereign-mail` dir `root:root 0700`).
   - Create the `mail-example_stalwart-data` volume and unpack `stalwart-data.tar` into it before starting Stalwart.
   - Restore `host-frontdoor.tar` (`Caddyfile`, `compose.yaml`, `.env`, ensuring `.env` is `root:root 0600`, or populate the Cloudflare Tunnel token from Bitwarden into `/opt/projects/host-frontdoor/.env`), bring up `host-frontdoor`, then bring up `mail-example`.
   - Re-enable `sovereign-mail-cert-sync.timer` and `sovereign-mail-backup.timer`.
6. **Run all 5 read-only verifiers** ([Chapter 07](07-8-gate-security-checklist.md)) and confirm **100% PASS** before declaring recovery complete.

---

## Chapter 06 Checklist

- [ ] `/etc/sovereign-mail/restic-password` saved securely in Bitwarden (`root:root 0600` on VPS).
- [ ] `/var/cache/restic` exists (`0700 root:root`); zero cache warnings in systemd journal.
- [ ] `sovereign-mail-backup.timer` active; `backup.sh` uses `EXIT`-trapped ~10s pause and `14d / 8w / 6m` retention.
- [ ] Cloudflare R2 bucket + bucket-scoped token configured in `/etc/sovereign-mail/backup-r2.env` (`0600`) and verified synced.
- [ ] [`deploy/verify/check-backup.mjs`](../deploy/verify/check-backup.mjs) exits `0` with `--require-r2`.

Next: **[07 — The 8-Gate Production Security Checklist](07-8-gate-security-checklist.md)**.
