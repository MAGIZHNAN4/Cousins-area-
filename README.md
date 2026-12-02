# Only Kutties Allowed — Full-stack family community MVP

A deployable family-community web app using:
- Vanilla HTML/CSS/JavaScript frontend
- Vercel serverless API
- Turso/libSQL database
- Email + password authentication
- HttpOnly signed session cookie
- Admin approval for new accounts

## Features implemented
- Registration with pending approval
- Admin bootstrap (first account)
- Sign in / sign out
- Member profiles (name, bio, avatar URL)
- Family feed with text and HTTPS image URLs
- Likes and comments
- Member directory and connection requests
- Private one-to-one conversations and messaging (polls every 5 seconds)
- Family events
- Notifications
- Admin panel: approve/reject requests and promote/demote members
- Responsive mobile and desktop layout

## Requirements
- Node.js 20+
- A Turso database
- A Vercel account (or local `vercel dev`)

## 1. Create a new Turso database
Create a database in the Turso dashboard. Choose a region near your family (e.g. Mumbai if available). Copy its database URL and create an auth token.

## 2. Configure environment variables
Copy `.env.example` to `.env.local` and set:
- `TURSO_DATABASE_URL`
- `TURSO_AUTH_TOKEN`
- `JWT_SECRET` (at least 32 characters; use a cryptographically random value)
- `ADMIN_NAME`
- `ADMIN_EMAIL`
- `ADMIN_PASSWORD` (at least 12 characters)
- `SETUP_SECRET` (temporary secret used to initialize tables)
- `COOKIE_SECURE=true` for HTTPS production

Never commit `.env.local`, expose credentials in browser code, or send tokens in chat.

## 3. Install and initialize locally
```bash
npm install
npx vercel dev
```
The frontend is served at the local URL shown by Vercel.

Initialize the schema one time:
```bash
curl -X POST http://localhost:3000/api?action=setup -H "x-setup-secret: YOUR_SETUP_SECRET"
```
PowerShell:
```powershell
Invoke-RestMethod -Method Post -Uri "http://localhost:3000/api?action=setup" -Headers @{"x-setup-secret"="YOUR_SETUP_SECRET"}
```
Check `GET /api?action=health`.

## 4. Create the first admin
With `ADMIN_NAME`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD` set, send:
```bash
curl -X POST http://localhost:3000/api?action=bootstrap
```
PowerShell:
```powershell
Invoke-RestMethod -Method Post -Uri "http://localhost:3000/api?action=bootstrap"
```
The first admin is created only if the users table is empty. Sign in through the website using the configured email/password.

After successful bootstrap, remove `ADMIN_PASSWORD` from deployment environment variables. Remove `SETUP_SECRET` after schema initialization. Keep `JWT_SECRET`, Turso URL and token.

## 5. Deploy to Vercel
- Push this project to a new GitHub repository.
- Import it in Vercel.
- Add the required environment variables in Project Settings → Environment Variables.
- Set `COOKIE_SECURE=true`.
- Deploy.
- Run schema setup and bootstrap against production once (temporarily add `SETUP_SECRET`, then remove it).

## Important production notes
This is a functional MVP, not a fully hardened commercial social network.
- Registration uses email/password, not SMS OTP.
- Image sharing accepts HTTPS image URLs; direct file uploads are not included. Add object storage (e.g. Cloudflare R2) for private uploads.
- Chat refreshes by polling, not WebSockets/push notifications.
- Add rate limiting, email verification/password reset, CSRF protection, moderation/reporting, audit logs, backup policy, and security review before broad public use.
- Admin bootstrap must be run once. Protect environment variables and do not expose API credentials.
- Keep the site invite-only in practice by approving only people you know.
