# Chaurasiya & Associates – Digital Law Office

Open it on any device and see the same data. Runs on Cloudflare: a Worker (API), D1 (database) and Cloudflare Access (login).

```
public/index.html   the app
src/worker.js       the API
schema.sql          database table
wrangler.toml       Cloudflare settings
```

> These files have not been deployed or tested by the author yet. Follow the steps and check each one. Cloudflare's screens change from time to time, so if a menu name differs, search the Cloudflare docs for the step.

## 1. Put the project on GitHub
1. On github.com click **New repository**, name it `chaurasiya-office`, choose **Private**, click **Create**.
2. Click **uploading an existing file**, drag in the whole contents of this folder (keep the `public` and `src` folders), and click **Commit changes**.

## 2. Create the database
1. In the Cloudflare dashboard open **Storage & Databases → D1 SQL Database → Create database**. Name it `chaurasiya-office`.
2. Copy the **Database ID** and paste it into `wrangler.toml` in place of `PASTE-YOUR-D1-DATABASE-ID-HERE`. Commit that change on GitHub.
3. Open the database's **Console** tab, paste the contents of `schema.sql`, and run it.

## 2b. Create file storage (R2)
Do this before step 3, or the deploy will fail because the bucket is missing.
1. In Cloudflare open **R2 Object Storage** and create a bucket named `chaurasiya-files`. R2 may need to be enabled first and may ask for a payment method. Check Cloudflare's current free allowance on its R2 pricing page.
2. Keep the bucket private. Do not turn on public access.

## 3. Deploy from GitHub
1. In Cloudflare open **Workers & Pages → Create → Import a repository** and choose your GitHub repo.
2. Keep the default deploy command (`npx wrangler deploy`) and deploy.
3. Cloudflare gives you an address like `chaurasiya-office.YOURNAME.workers.dev`. Every push to GitHub now redeploys automatically.

The API refuses all requests until step 5 is finished, so the data is safe in the meantime.

## 4. Protect it with a login (Cloudflare Access)
The app has no password screen of its own. Cloudflare Access puts a Google or email-code login in front of it.
1. Open **Zero Trust** in the Cloudflare dashboard and create your team name if asked. Check the current free-plan limits and sign-up requirements on Cloudflare's pricing page.
2. In your Worker go to **Settings → Domains & Routes** and enable **Cloudflare Access** for the workers.dev address. This creates an Access application.
3. Edit its policy so that **only your own email address** (and any advocates you trust) is allowed.

## 5. Tell the Worker who to trust
1. In Zero Trust note your **Team domain** (looks like `myfirm.cloudflareaccess.com`).
2. Open the Access application and copy its **Application Audience (AUD) tag**.
3. Put both into `wrangler.toml` under `[vars]`, commit, and wait for the redeploy.
4. Open your site address, log in, and check the top-right shows your email and **Saved**.

## 6. Connect Google Drive (optional)
Follow the steps on the app's **Settings** page. When asked for the authorised JavaScript origin, use your site address, for example `https://chaurasiya-office.YOURNAME.workers.dev`.

## How saving works
- Each client, case, task, draft, library item, room and board is one row in D1.
- Changes save about a second after you stop typing. The top bar shows Saved, Saving or an error.
- If two devices edit the same record, the later save wins. Avoid editing the same draft on two devices at once.
- When the server cannot be reached the app shows a read-only saved copy and says so. It does not queue offline edits.
- One record can be about 1.5 MB at most (matters only for large sketch boards).
- Uploaded files (PDF, Word, Excel, text, images, up to 25 MB each) go into the private R2 bucket and are served only through the logged-in API. Delete removes them permanently.
- The backup file contains record details but not the uploaded files themselves.

## Run locally (optional)
```
echo 'ALLOW_INSECURE_DEV=true' > .dev.vars
npx wrangler d1 execute chaurasiya-office --local --file=schema.sql
npx wrangler dev
```
Never set `ALLOW_INSECURE_DEV` anywhere except `.dev.vars`; it disables login checks.

## Security notes
- The Worker checks the Cloudflare Access token itself on every API call, so a mistake in the Access setup cannot expose data through `/api`.
- Do not commit `.dev.vars` or any secret. The Drive Client ID is public by design; no secret is used.
- Anyone you allow in Access can read and change all data. Per-advocate permissions are not built yet.
- Take a backup from Settings regularly. It contains client information.
