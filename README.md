# R forma — plans to pro forma

Live at https://cestimate.org (Netlify project `plans-to-pro-forma`).

Upload architectural plan PDFs; Claude reads them, the app fills the 915 Dean rent model in the browser and exports the completed Excel.

## What's here
- `dist/` — the built site exactly as deployed (app, `login.html`, `admin.html`, template workbook, sample data).
- `netlify/functions/claude.mts` — session-gated streaming proxy to the Anthropic API.
- `netlify/functions/auth.mts` + `netlify/lib/auth.mts` — accounts (Netlify Blobs), sign in / request access / admin approval, signed session cookie.
- `netlify.toml` — publishes `dist`, no build step needed; `/login` and `/admin` routes.

## Settings (Netlify → Environment variables)
- `ANTHROPIC_API_KEY` (required)
- `CLAUDE_MODEL` (optional), `AUTH_SECRET` (optional), `ADMIN_EMAILS` (optional, defaults to roeipaz@gmail.com, info@p-national.com)

## Deploy
Zip this folder (without `node_modules`) and drop it on the Netlify Deploys page, or link this repo to the Netlify project.

Note: the original editable front-end source (`src/`) isn't in this repo; `dist/` holds the compiled app.
