# VaultD

VaultD is a Vercel-ready encrypted document vault built with React, Vite, and Tailwind CSS.

## Features

- Password-protected app entry
- AES-GCM encrypted local storage using a PBKDF2-derived key
- Optional encrypted MySQL sync through the included XAMPP PHP API
- Categories for IDs, passwords, documents, and notes
- Upload support for ID and document images
- Search, category filters, add, edit, delete, and export/import
- Optional PIN lock for sensitive entries
- Responsive interface for desktop and mobile

## XAMPP Database

VaultD stores only encrypted blobs in MySQL. The browser encrypts/decrypts
the data with the master password.

1. Start Apache and MySQL in XAMPP.
2. Import the schema:

```bash
C:\xampp\mysql\bin\mysql.exe -u root < database\mysql\001_initial_schema.sql
```

3. Copy `server/vaultd-api` to:

```text
C:\xampp\htdocs\vaultd-api
```

The local API URL is:

```text
http://127.0.0.1/vaultd-api/vault.php
```

Create or unlock a vault using a Vault ID plus the master password.

## Development

```bash
npm install
npm run dev
```

## Production Build

```bash
npm run build
```

## Deploying to Vercel

Import this repository in Vercel. The included `vercel.json` uses:

- Build command: `npm run build`
- Output directory: `dist`
- Framework: Vite

For Vercel deployment, use a hosted API/database URL in `VITE_VAULTD_API_URL`.
`127.0.0.1` works only on your local computer with XAMPP running.
