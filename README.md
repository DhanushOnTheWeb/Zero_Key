# ZERO_KEY // Encrypted File Vault (v3)

Zero-knowledge, client-side encrypted file vault supporting files and `.zip` archives up to **500 MiB each**.

Comes with **two ready-to-use deployment modes** in the same repo:
1. **Cloud (100% cardless, 24/7, free):** **Vercel + Neon Postgres + Backblaze B2 (10 GB free)** (`public/`, `api/`, `vercel.json`)
2. **Local / VM (offline or self-hosted):** Single-file Python + SQLite3 (`filevault.py`)

---

## Features

- **Client-side AES-256-GCM encryption** for both file contents and metadata (filenames, MIME types, sizes, categories).
- **Per-chunk authenticated encryption** with fresh random 12-byte IVs and AAD bound to `vaultId`, `fileId`, `chunkIndex`, and `isFinal`.
- **Up to 500 MiB per file** using streaming 16 MiB chunks and direct-to-disk streaming downloads in Chrome/Edge (`showSaveFilePicker()`).
- **Optional Layer-2 protection** (alphanumeric + special symbol key) enforced server-side across vault unlock and file operations.
- **30-day inactivity auto-purge** removes vaults (DB rows + encrypted chunks) not visited within 30 days.
- **Tactical dark terminal / glassmorphism UI** with 15-second binary-rain unlock loader and typewriter welcome screen.
- Includes optional standalone React + TypeScript component: `WelcomeScreen.tsx`.

---

## Cloud Deploy (Cardless, Free, 24/7): Vercel + Neon + Backblaze B2

### 1. Create a **Neon Postgres** Database (Free, No Card)
1. Sign up at https://neon.tech and create a new project (`zero-key`).
2. Copy the **Connection string** (`DATABASE_URL`, starts with `postgresql://...`).
*(Tables `vaults` and `vault_files` are created automatically on first request.)*

### 2. Create a **Backblaze B2** Bucket (10 GB Free, No Card)
1. Sign up at https://www.backblaze.com/cloud-storage.
2. Go to **Buckets → Create a Bucket**:
   - Name: e.g. `zero-key-vault-yourname`
   - Privacy: **Private**
3. Copy the bucket **Endpoint** (e.g. `s3.us-west-004.backblazeb2.com`) and **Region** (`us-west-004`).
4. Go to **Application Keys → Add a New Application Key**:
   - Restrict access to your new bucket (**Read and Write**).
   - Copy **`keyID`** (`B2_KEY_ID`) and **`applicationKey`** (`B2_APP_KEY`).
5. Under your bucket → **CORS Rules**, add a rule allowing browser uploads/downloads directly to B2:
   - Choose **"Share everything in this bucket with all origins"** *(for `PUT`, `GET`, `HEAD`)*, OR set custom CORS for your Vercel URL (`https://your-project.vercel.app`) allowing `s3_put`, `s3_get`, `s3_head`, exposed header `ETag`, and allowed headers `*`.
   - With the B2 CLI or AWS S3 CORS JSON:
     ```json
     [
       {
         "AllowedOrigins": ["https://your-project.vercel.app"],
         "AllowedMethods": ["PUT", "GET", "HEAD"],
         "AllowedHeaders": ["*"],
         "ExposeHeaders": ["ETag"],
         "MaxAgeSeconds": 3600
       }
     ]
     ```

### 3. Deploy on **Vercel** (Free, No Card)
1. Go to https://vercel.com/new and import your GitHub repository (`Zero_Key`).
2. Add these **Environment Variables** in Vercel:
   - `DATABASE_URL` — your Neon Postgres connection string
   - `B2_ENDPOINT` — e.g. `https://s3.us-west-004.backblazeb2.com`
   - `B2_REGION` — e.g. `us-west-004`
   - `B2_BUCKET` — your private B2 bucket name
   - `B2_KEY_ID` — your B2 application key ID
   - `B2_APP_KEY` — your B2 application key
   - `CRON_SECRET` — any long random secret string (authorizes the daily 30-day auto-purge cron at `03:00 UTC`)
3. Click **Deploy**!

Once deployed, open your `https://your-project.vercel.app` link on **any phone or laptop**—24/7, even when your PC is shut down.

---

## Local Mode (Offline / PC / VM)

```bash
python filevault.py
```

Open `http://127.0.0.1:8000` in Chrome or Edge.
- Database: `vault_v3.db` (auto-created & migrated)
- Encrypted chunks: `vault_blobs/` (auto-created)

---

## Security Notes

- Use strong passphrases (`GEN_KEY`) and enable **Layer-2** when hosting online.
- Minimum main key length is 3 characters—avoid short keys on any public URL.
- Forgetting your key or leaving a vault unvisited for 30 days permanently loses access to its data.
