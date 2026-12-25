# ZERO_KEY // Encrypted File Vault (v3)

Zero-knowledge, client-side encrypted file vault backed by SQLite3 and disk-backed 16 MiB encrypted chunks (supports files and `.zip` archives up to **5 GiB each**).

## Features

- **Client-side AES-256-GCM encryption** for both file contents and metadata (filenames, MIME types, sizes, categories).
- **Per-chunk authenticated encryption** with fresh random 12-byte IVs and AAD bound to `vaultId`, `fileId`, `chunkIndex`, and `isFinal`.
- **Up to 5 GiB per file** using streaming 16 MiB chunks stored on disk under `vault_blobs/` (no SQLite BLOB limit) and direct-to-disk streaming downloads in Chrome/Edge (`showSaveFilePicker()`).
- **Optional Layer-2 protection** (alphanumeric + special symbol key) enforced server-side across vault unlock and file operations.
- **30-day inactivity auto-purge** removes vaults (SQLite rows + disk chunks) not visited within 30 days.
- **Zero external Python dependencies** — uses Python's standard library only.
- **Tactical dark terminal / glassmorphism UI** with 15-second binary-rain unlock loader and typewriter welcome screen.
- Includes optional standalone React + TypeScript component: `WelcomeScreen.tsx`.

## Local Quick Start

```bash
python filevault.py
```

Open `http://127.0.0.1:8000` in Chrome or Edge.

- Database: `vault_v3.db` (auto-created & migrated)
- Encrypted chunks: `vault_blobs/` (auto-created)
- Both `*.db*` and `vault_blobs/` are excluded in `.gitignore`.

## Deploy on Oracle Cloud Always Free (Ubuntu + Caddy HTTPS)

> Web Crypto (`crypto.subtle`) and streaming saves require **HTTPS** when accessed from other devices.

1. Create an **Always Free Ubuntu VM** on Oracle Cloud with enough block storage for your encrypted zips (up to 200 GB free).
2. Install Python 3 and Caddy:
   ```bash
   sudo apt update && sudo apt install -y python3 git caddy
   ```
3. Clone this repository:
   ```bash
   git clone <YOUR_GITHUB_REPO_URL> ~/zero-key
   cd ~/zero-key
   ```
4. Create a systemd service `/etc/systemd/system/zero-key.service`:
   ```ini
   [Unit]
   Description=ZERO_KEY Encrypted File Vault
   After=network.target

   [Service]
   Type=simple
   User=ubuntu
   WorkingDirectory=/home/ubuntu/zero-key
   ExecStart=/usr/bin/python3 /home/ubuntu/zero-key/filevault.py
   Restart=always
   RestartSec=3

   [Install]
   WantedBy=multi-user.target
   ```
   Enable and start it:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now zero-key
   ```
5. Put **Caddy** (with automatic HTTPS + rate limiting/access control) or **Tailscale Serve** in front of `127.0.0.1:8000`:
   - **Private (recommended):** install Tailscale on the VM and run `sudo tailscale serve --bg 8000`.
   - **Domain with HTTPS:** configure `/etc/caddy/Caddyfile`:
     ```caddyfile
     vault.yourdomain.com {
         reverse_proxy 127.0.0.1:8000
     }
     ```
     and run `sudo systemctl reload caddy` (open ports 80/443 in Oracle VCN Security List + VM firewall).

## Security Notes

- Use strong passphrases (`GEN_KEY`) and enable **Layer-2** when hosting remotely.
- Minimum main key length is 3 characters—avoid short keys on any internet-accessible URL.
- Forgetting your key or leaving a vault unvisited for 30 days permanently loses access to its data.
- Keep regular backups of `vault_v3.db` and `vault_blobs/` if storing critical files.
