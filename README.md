# Chaurasiya & Associates – Digital Law Office

Open it on any device and see the same data. Runs on Cloudflare (Worker + D1 database). Sign in with a user ID and password.

```
public/index.html   the app
src/worker.js       the API and sign-in
schema.sql          database table
wrangler.toml       Cloudflare settings
```

> Not fully tested by the author on Cloudflare itself. Follow the steps and check each one. Screens change from time to time.

## 1. GitHub
Keep the folders exactly: `public/index.html`, `src/worker.js`, and `wrangler.toml`, `schema.sql`, `.gitignore`, `README.md` at the top level. A Private repository is recommended.

## 2. Database
1. Cloudflare dashboard, **Storage & Databases, D1**. Create a database named `chaurasiya-office`.
2. Put its Database ID in `wrangler.toml` (`database_id`).
3. Open the database **Console**, paste the contents of `schema.sql`, and run it.

## 3. Deploy
Cloudflare, **Workers & Pages, Create, Import a repository**. Keep the default deploy command. Every push to GitHub redeploys.

## 4. Choose your first sign-in (three secrets)
In the Worker, open **Settings, Variables and Secrets, Add**. For each, choose type **Secret**:
- `ADMIN_USERNAME`: the user ID you want, 3 to 32 characters, lowercase letters, numbers, dot, underscore or hyphen (for example `vinay`).
- `ADMIN_PASSWORD`: a temporary password of at least 10 characters. You will replace it at first sign-in.
- `SESSION_SECRET`: at least 40 random characters (use a password manager's generator). Never share it.

Save and deploy. Never put these in GitHub.

## 5. First sign-in
1. Open your site and sign in with `ADMIN_USERNAME` and `ADMIN_PASSWORD`.
2. You are asked to choose your own password. After that the temporary password stops working.
3. Open **Settings, Users, Add user** to create IDs for advocates or staff. Each person must choose their own password at first sign-in.

## Forgot the administrator password?
In the D1 **Console** run `DELETE FROM users;` and then sign in again with `ADMIN_USERNAME` and `ADMIN_PASSWORD` (keep those secrets for this reason; they only work when no users exist). This removes all user accounts, not your data. Add the other users again afterwards.

## Google Drive (optional)
Set up a Google OAuth Client ID as shown on the app's **Settings** page. It is only for Drive and is unrelated to signing in.

## How it works
- Passwords are stored only as salted PBKDF2-SHA256 hashes. After 5 wrong tries an account is locked for 15 minutes.
- Sessions last 7 days. Changing or resetting a password, or deleting a user, ends their older sessions.
- Each client, case, task, draft and so on is one row in D1. Changes save a second after you stop typing.
- If two devices edit the same record, the later save wins.
- If the server can't be reached the app shows a read-only copy and says so.

## Limits and safety
- Everyone you add can read and change all data. Per-advocate permissions are not built yet.
- Use a long, unique password. A password is weaker than Google sign-in with two-step verification.
- Take a backup from Settings regularly. It contains client information.
- If sign-in shows "Server error" on Cloudflare's free plan, the password check may be using too much processing time. Lower `PBKDF2_ITERATIONS` in `wrangler.toml` (for example to `50000`) and redeploy.

## Run locally (optional)
```
echo 'ALLOW_INSECURE_DEV=true' > .dev.vars
npx wrangler d1 execute chaurasiya-office --local --file=schema.sql
npx wrangler dev
```
`ALLOW_INSECURE_DEV` turns off sign-in. Use it only in `.dev.vars`.
