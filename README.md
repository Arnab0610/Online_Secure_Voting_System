# ECI Digital EVM & Online Voting System (Node.js / Express / EJS)

Secure Online Voting System and Election Commission Central Control Portal migrated from PHP 8.1/MySQL to TypeScript, Node.js, Express, and EJS with AES-256-CBC ballot encryption and SHA-256 hash verification.

## Quick Start

```bash
npm install
npm run dev
```

The server listens on `http://0.0.0.0:3000`.

## Demo Credentials

- **Voter EVM Portal (`/`)**
  - Eligible Voter 1: `WB/16/166/482910` / `123456` (Kolkata North AC-166)
  - Eligible Voter 2: `WB/16/166/559102` / `123456` (Kolkata North AC-166)
  - Eligible Voter 3: `WB/17/171/301844` / `123456` (Howrah Central AC-171)
- **Admin Control Portal (`/admin`)**
  - Super Admin: `harie` / `dummy_password`
  - Election Officer: `officer_ananya` / `officer123`
  - Auditor: `auditor_subhajit` / `auditor123`
- **Ballot Vault Decryption Key**
  - Master Key: `ELECTION@2026#SECURE`

## Scripts

- `npm run dev` — Start development server on port 3000
- `npm run build` — Type-check TypeScript (`tsc --noEmit`)
- `npm run lint` — Run ESLint across `server.ts` and `src/`
- `npm test` — Run unit tests for cryptography, voting, tallying, KYC workflow, and vault unlocking
