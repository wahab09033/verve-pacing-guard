# Verve Pacing Guard

Atomic campaign pacing ledger and Vue-to-React state parity console built for Verve For Advertisers (VFA) high-volume bid streams.

## Features
- **Atomic Budget Pacing API (`POST /api/pacing/burst`)**: Serializes concurrent bid reservations with zero overspend drift and SHA-256 idempotency replay blocking, alongside an unguarded race-condition comparison mode.
- **Vue-to-React Contract Parity (`POST /api/parity/fix`)**: Audits legacy Vue 2 VFA modules against React 19 + TypeScript payload schemas (`cap_window_sec`, `daily_cap_micros`, `consent_tcf_v2`).
- **Security Hardening**: Strict CSP, HSTS, `X-Frame-Options: DENY`, prototype-pollution key rejection, and per-IP rate limiting.

## Run Locally
```bash
npm test
npm start
```
