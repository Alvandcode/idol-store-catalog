# Publisher intake gateway (Cloudflare Worker)

This gateway lets the Android app submit a publisher repository without embedding a GitHub token in the APK. It creates an Issue in the catalog repository; the existing publisher-review workflow then performs the read-only audit and posts its Persian report.

## Security model

- The GitHub token exists only as a Cloudflare Worker secret. It is never sent to the Android app.
- Use a fine-grained token scoped to **Alvandcode/idol-store-catalog only**, with **Issues: Read and write**. Do not grant Contents write.
- The worker accepts only canonical public GitHub repository URLs and requires both publisher declarations.
- A Cloudflare Rate Limiting binding is mandatory. If it is missing or unavailable, the endpoint fails closed.
- Suggested rate limit: 5 submissions per source IP per 3600 seconds.
- The worker never clones, builds, imports, or executes publisher code.
- Successful submission means only that an audit request was created; it is not approval or publication.

## Deploy without Node.js or Wrangler

1. In Cloudflare Dashboard, open **Workers & Pages** and create a Worker named `idol-publisher-intake`.
2. Open its editor, replace the starter script with the complete contents of `worker.js`, and deploy.
3. In Worker **Settings → Variables and Secrets**, add:
   - Secret `GITHUB_TOKEN`: the fine-grained GitHub token described above.
   - Variable `CATALOG_OWNER`: `Alvandcode`.
   - Variable `CATALOG_REPO`: `idol-store-catalog`.
4. In **Settings → Bindings**, add a **Rate limiting** binding:
   - Variable name: `PUBLISHER_LIMITER`
   - Limit: 5
   - Period: 3600 seconds
5. Deploy again after adding bindings. If Cloudflare presents a different UI label for the Rate limiting binding, use the binding type that exposes `limit({ key })` to Workers.
6. Copy the deployed Worker URL. The Android app will use it in the next integration change.

## API

POST JSON:

```json
{
  "repositoryUrl": "https://github.com/owner/repository",
  "publisherDeclaration": true,
  "understandsReview": true
}
```

Success: HTTP 201 with `ok`, `issueNumber`, and `statusUrl`.

The client must not retry automatically on 429. For 5xx responses, show a retry action to the user. The endpoint deliberately returns generic server errors and never exposes GitHub API diagnostics.

## Not included yet

- Android form and status tracking UI.
- Cloudflare deployment and secret configuration (must be done in the account owner’s dashboard).
- Deeper dependency-license, reproducible-build, APK/source provenance, and signer verification.
- Automatic catalog promotion. It remains disabled.
