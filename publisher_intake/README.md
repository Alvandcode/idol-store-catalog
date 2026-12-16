# Independent publisher portal

The publisher experience is a static website, separate from the Android app. It submits a public GitHub repository URL to the Cloudflare Worker; the existing catalog workflow performs the read-only audit and posts its report to the GitHub Issue.

## Files
- `site/index.html`: responsive Persian/English publisher form.
- `site/config.js`: public Worker endpoint configuration (no secret).
- `worker.js`: server-side gateway. The GitHub token stays in Cloudflare.

## Configure and deploy
1. Deploy `worker.js` in Cloudflare Dashboard → Workers & Pages → Create Worker. No Node.js or Wrangler is required.
2. Add Secret `GITHUB_TOKEN`: a fine-grained token limited to `Alvandcode/idol-store-catalog`, with **Issues: Read and write** only. Do not grant Contents write.
3. Add variables:
   - `CATALOG_OWNER=Alvandcode`
   - `CATALOG_REPO=idol-store-catalog`
   - `PORTAL_ORIGIN=https://alvandcode.github.io` (origin only; no repository path or trailing slash)
4. Add a Rate Limiting binding named `PUBLISHER_LIMITER`, limit 5 requests per 3600 seconds. The Worker fails closed if this binding is missing or unavailable.
5. In `site/config.js`, replace the placeholder with the exact deployed Worker URL, e.g. `https://your-worker.your-subdomain.workers.dev`. This URL is public; never put the GitHub token here.
6. In repository Settings → Pages, select **GitHub Actions** as the build and deployment source. The included workflow publishes only `publisher_intake/site` after the changes reach `main`.
7. Ensure `PORTAL_ORIGIN` matches the GitHub Pages origin exactly. Redeploy the Worker after changing variables or bindings.

## Submission behavior
- The form accepts only canonical public GitHub repository URLs.
- Both publisher declarations are required.
- The Worker applies per-IP rate limiting and a 4 KiB request-body limit.
- The Worker creates an Issue; the catalog audit workflow then posts its report. A successful submission is not approval or publication.
- The publisher can update or reopen the Issue after making corrections to trigger another review.
- Publisher source is never cloned, built, imported, or executed by this intake path.
- No GitHub token is exposed to the browser or Android app.

## Local checks
Run the standard-library test without installing dependencies:
```sh
python3 -m unittest discover -s tests -p "test_publisher_portal.py" -v
```

## Not yet enabled
- Automatic catalog promotion/publication remains disabled.
- Deep transitive dependency license analysis, reproducible APK/source provenance, and publisher signer verification remain follow-up security gates.
- GitHub Pages and Cloudflare deployment require account-owner configuration; this PR does not deploy either service.


## Catalog promotion
After a maintainer has reviewed the submission evidence, apply the repository label publisher-approved to its Issue. The promotion workflow reruns every check and, only when all license, APK, signer, package and attestation gates pass, creates a pull request for apps.json. It never writes directly to main or auto-merges. The repository must allow GitHub Actions to create pull requests (Settings → Actions → General → Workflow permissions).
