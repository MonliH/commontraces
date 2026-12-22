# Deploying

One way to run commontraces in public: the app on [Railway](https://railway.com), the database on [Supabase](https://supabase.com), trace files on [Cloudflare R2](https://developers.cloudflare.com/r2/), and Cloudflare in front. Uploads and downloads go straight between browsers and R2, so the app server only sends HTML.

You need a domain on Cloudflare (Cloudflare Registrar can sell you one, or move its DNS there). Below, `commontraces.org` is the site and `files.commontraces.org` is the bucket (swap in your own if you fork this).

## 1. Supabase (database)

1. Create a project. The free plan pauses after a week without use, so a public site wants Pro.
2. Open **Connect** and copy the **Session pooler** connection string (port 5432). Supabase's direct connection uses IPv6 by default, and the pooler also works over IPv4, which is what most hosts use.
3. Put your database password into the string. This is `DATABASE_URL`.

The app creates its tables on start. Row level security is on for every table with no policies, so Supabase's public API keys can't read anything; only the app's own connection can.

## 2. R2 (trace files)

1. Create a bucket, e.g. `commontraces`.
2. **Settings → Custom Domains:** connect `files.commontraces.org`. This is `CP_PUBLIC_URL`. (Don't use the `r2.dev` address in production; it's rate limited.)
3. **Settings → CORS policy:**

   ```json
   [
     {
       "AllowedOrigins": ["https://commontraces.org"],
       "AllowedMethods": ["GET", "PUT"],
       "AllowedHeaders": ["Content-Type"],
       "MaxAgeSeconds": 3600
     }
   ]
   ```

4. **Settings → Object lifecycle rules** (a backstop): add a rule for prefix `incoming/` that deletes objects after 1 day. These are uploads that were never saved as drafts. The site deletes them itself every hour, so this only matters while the site is down.
5. **R2 → Manage API tokens:** create a token with **Object Read & Write** on this bucket only. Note the access key ID, the secret, and the S3 endpoint (`https://<account id>.r2.cloudflarestorage.com`).

## 3. Turnstile (optional bot check on sign-up)

In Cloudflare, **Turnstile → Add widget** for `commontraces.org`. Note the site key and secret key.

## 4. Railway (app)

1. **New project → Deploy from GitHub repo** and pick this repo.
2. In the service's **Variables**, set:

   | Variable | Value |
   |---|---|
   | `RAILWAY_DOCKERFILE_PATH` | `server/Dockerfile` |
   | `CP_SECRET` | output of `openssl rand -hex 32` |
   | `CP_SECURE` | `1` |
   | `DATABASE_URL` | from step 1 |
   | `CP_BUCKET` | `commontraces` |
   | `CP_S3_ENDPOINT` | `https://<account id>.r2.cloudflarestorage.com` |
   | `CP_S3_REGION` | `auto` |
   | `AWS_ACCESS_KEY_ID` | from step 2 |
   | `AWS_SECRET_ACCESS_KEY` | from step 2 |
   | `CP_PUBLIC_URL` | `https://files.commontraces.org` |
   | `CP_NAME` | `commontraces` |
   | `CP_SOURCE_URL` | this repo's URL |
   | `CP_CONTACT` | optional: a contact email, shown in the footer |
   | `CP_SITE_URL` | `https://commontraces.org` (used in install scripts and the agent skill) |
   | `CP_TURNSTILE_SITEKEY`, `CP_TURNSTILE_SECRET` | from step 3, optional |
   | `CP_RESEND_KEY`, `CP_MAIL_FROM` | optional: a [Resend](https://resend.com) API key, and a From address on a domain Resend has verified. They turn on the optional email field, password resets and reminders |
   | `CP_POSTHOG_KEY` | optional: a [PostHog](https://posthog.com) project key. With a key set, the server sends individual events to PostHog, including browser page views and requests for the CLI download. For a project outside PostHog's US cloud, also set `CP_POSTHOG_HOST` (`https://eu.i.posthog.com` for the EU cloud) |
   | `CP_CLIENT_IP_HEADER` | `CF-Connecting-IP` |
   | `CP_ORIGIN_SECRET` | another `openssl rand -hex 32` |

3. **Settings → Networking → Custom domain:** add `commontraces.org`. Railway shows a CNAME target; add it in Cloudflare DNS with the proxy on (orange cloud).
4. In Cloudflare, **Rules → Transform Rules → Modify Request Header:** for `commontraces.org`, set the header `X-Origin-Auth` to your `CP_ORIGIN_SECRET`. With that, the app answers only requests that came through Cloudflare, including its own `*.up.railway.app` address, so visitors can't fake the address the rate limits use.
5. Deploy. **Sign up straight away: the first account becomes the admin.**
5. In Cloudflare, **Caching → Configuration → Browser Cache TTL:** pick **Respect Existing Headers**. The site marks each published trace `max-age=300`, so a trace that is deleted or hidden is gone within five minutes. [Any longer setting here wins over that](https://developers.cloudflare.com/cache/how-to/edge-browser-cache-ttl/set-browser-ttl/), and commontraces.org's was four hours in December 2026: a browser that has the file keeps showing it, and nothing you do on the site can reach it.

   Traces published before the site sent that header don't have it. Purge them once after changing the setting (**Caching → Configuration → Purge Cache → Custom purge**), and purge the address of any trace taken down because of what's in it.

## 5. The index

Nothing to set up. `/download-data` points at `exports/index.jsonl.gz` in the bucket: one line for each published trace, with the address of its file. The site writes it when it starts, once a day after that, and a few minutes after a trace is published, deleted or hidden. Look for `index: wrote N traces` in the service's logs.

## Costs, roughly

- Supabase Pro: $25 a month.
- R2: free up to 10 GB, then a little under 2 cents per GB a month. No charge for downloads.
- Railway: Hobby is $5 a month including $5 of usage; a small service fits in about that.
- Cloudflare proxy and Turnstile: free.
