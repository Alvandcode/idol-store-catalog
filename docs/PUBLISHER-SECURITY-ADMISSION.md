# Publisher security gates and catalog admission

## Dependency license inventory

The intake audit parses supported lockfiles as data only; it does not execute publisher code or build scripts. Supported formats currently include npm package-lock/npm-shrinkwrap, Yarn, pnpm, Cargo.lock, Poetry.lock, Pipfile.lock, pinned requirements files, Gradle dependency lockfiles, go.sum, pubspec.lock, and Gemfile.lock.

For ecosystems with a supported registry lookup, the audit resolves the exact package version and reads its declared license metadata. It compares dependency license expressions against the publisher repository's declared root SPDX license. Missing lockfiles, incomplete requirements files, unsupported ecosystems, unrecognized SPDX expressions, missing registry metadata, lookup caps, and parse errors remain manual-review states. Known incompatible licenses are blocking.

Registry metadata is not a substitute for inspecting the actual license text and notices. The report retains per-package versions, source lockfiles, declared license and compatibility status. A legal reviewer must resolve unknown and ambiguous cases before approval.

## APK and source evidence

The intake workflow downloads release APK assets with a 200 MiB per-file cap, verifies byte count and SHA-256, runs apksigner verify --print-certs, reads the package ID from the APK manifest via aapt, and compares that ID with the source Gradle applicationId/namespace candidates.

Automatic admission requires all APK assets in the selected stable release to pass:
- cryptographic APK signature verification;
- exact package ID match with the source inventory;
- exact signer fingerprint match against the manually reviewed scanner-config/trusted-apk-signers.json baseline;
- GitHub artifact attestation verified against an exact workflow/repository allowlist in scanner-config/trusted-attestation-signers.json, pinned to the release tag.

New signer fingerprints and attestation workflows are never enrolled automatically. Obtain independent publisher evidence, verify the fingerprint out-of-band, review the exact workflow source, then add the baseline through a separate reviewed change. APK signature validity alone does not establish publisher identity. Artifact attestation is provenance evidence, not proof of a reproducible build.

The source is never cloned, built, installed, imported, or executed in this process. This protects the catalog workflow from untrusted build scripts, but means source-to-binary reproducibility is not established automatically.

## Catalog promotion

Create the publisher-approved repository label once under Issues → Labels (for example, a neutral blue label). A trusted maintainer may add this label to a submission issue only after reviewing its evidence. Enable “Allow GitHub Actions to create and approve pull requests” under Settings → Actions → General → Workflow permissions. The promotion workflow then re-runs the repository, dependency, APK, signer, and attestation checks from scratch.

Only if every gate passes does the workflow create a new branch and a pull request updating apps.json. It never writes directly to the default branch and never auto-merges. Duplicate repository URLs, package IDs, and catalog IDs are rejected. Normal CI and maintainer review remain required before merge.

## Deployment

### GitHub Pages
1. Merge the portal changes only after review.
2. Open repository Settings → Pages.
3. Set Build and deployment source to GitHub Actions.
4. In publisher_intake/site/config.js, replace the Worker URL placeholder with the actual public Worker URL.
5. Push/merge that configuration to the default branch. The Pages workflow validates the endpoint and publishes only publisher_intake/site.

### Cloudflare Worker
1. In Cloudflare Dashboard → Workers & Pages, create a Worker and paste the contents of publisher_intake/worker.js.
2. Add secret GITHUB_TOKEN: fine-grained token scoped only to this catalog repository with Issues read/write. Do not grant Contents write.
3. Add variables CATALOG_OWNER=Alvandcode, CATALOG_REPO=idol-store-catalog, and PORTAL_ORIGIN equal to the exact Pages origin (scheme and host only).
4. Add the Rate Limiting binding PUBLISHER_LIMITER with 5 requests per 3600 seconds. The Worker fails closed if unavailable.
5. Deploy, copy the Worker URL into publisher_intake/site/config.js, and redeploy the Pages change.

No Node.js, Wrangler, or GitHub token in the browser is required. The repository workflow cannot deploy into a Cloudflare account without that account's explicit secret and binding configuration.
