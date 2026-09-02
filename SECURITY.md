# Security Policy & Supply-Chain Controls

This repo is hardened against the supply-chain attacks that hit this org in 2026
(import-time remote-code-execution, committed `.env` secrets, forged-author evil
merges, force-push history rewrites, crypto-miner install hooks).

## What protects this repo

**Server-side (cannot be bypassed locally):**
- Branch protection / ruleset on the default branch: PR required, ≥1 approval,
  linear history (blocks evil merges), signed commits required (blocks author
  forgery), force-push and branch deletion blocked, required status checks.
- `supply-chain-guard` GitHub Actions workflow runs on every PR/push:
  structural tripwire + gitleaks secret scan + osv-scanner dependency scan.

**Local (developer convenience — enable after clone):**
```bash
git config core.hooksPath .githooks     # runs the tripwire before each commit
```

## Every developer must do this once

1. **Enable commit signing** (required to merge — unsigned commits are rejected):
   ```bash
   # SSH signing (simplest — reuses your GitHub SSH key)
   git config --global gpg.format ssh
   git config --global user.signingkey ~/.ssh/id_ed25519.pub
   git config --global commit.gpgsign true
   # then add the SAME key as a "Signing Key" at github.com/settings/keys
   ```
2. **Block npm install-time code execution** (kills the miner/RCE-on-install vector):
   ```bash
   npm config set ignore-scripts true        # ~/.npmrc, machine-wide
   ```
   Re-enable per-project only for packages you trust that genuinely need it.
3. Use `npm ci` (not `npm install`) and commit lockfiles.
4. Never commit `.env`. Never remove `.env` from `.gitignore`.

## Reporting

Suspected compromise: rotate your GitHub PAT + SSH keys immediately, then contact
the repo owner out-of-band (not via a PR/issue on a possibly-compromised repo).

## Known IOCs (org incidents — keep blocked)

- C2 / payload host: `auth-confirm-eight.vercel.app`
- Worm C2 IPs: `23.27.13.135`, `23.27.244.241`, `150.251.113.223`
- Worm markers: `A9-0704`, `C260512A`, `RS260605`, `main.inz.cjs`
- Any `npm/lib/cli.js` not matching the upstream byte size
- LaunchAgents named `com.apple.softwareupdate.agent`/`.background`, `com.clipboard-bot`
