# Idol Security Scanner v2.6 — Trust Percentage Model

The scanner assesses the latest stable release source archive and its downloadable assets. Downloaded files are never executed. Each application receives a **trust percentage (1–100)**, an independent coverage percentage, and traceable evidence.

> The trust percentage is a heuristic score based on observed evidence. It is not a calibrated probability or a guarantee that an application is safe. The scanner does not decide whether a user may install an app; installation remains the user's choice.

## Engines

ClamAV scans source and release assets; OSV-Scanner checks known dependency vulnerabilities; YARA scans source and individual assets; Semgrep performs static source analysis; Gitleaks detects exposed secrets; Binary Inspection checks file structure, archive metadata, embedded executables and integrity; apksigner verifies APK signatures when installed; GitHub Artifact Attestations are checked with `gh attestation verify` for cryptographic provenance, source repository/tag identity, and an exact subject SHA-256 match.

## Scoring

Each result exposes:
- `trust_percent`: heuristic trust score from 1 to 100.
- `assessment_coverage_percent`: proportion of expected checks that actually completed.

Source analysis contributes 50 points of coverage (ClamAV 14, OSV 11, YARA 10, Semgrep 9, Gitleaks 6). Release assets contribute the other 50 points, divided per asset among binary inspection (23%), Android static analysis (12%), ClamAV (37%), YARA (18%) and artifact attestation (10%). Android analysis is marked `not_applicable` for non-APK assets.

Formula:
`trust_percent = max(1, round(coverage × (100 - capped_penalty) / 100))`

Findings reduce the score according to engine and severity. Examples: a ClamAV malware match costs 90 points, critical YARA 80, high YARA 55, high-severity OSV 25, and a possible leaked secret 20. Total penalty is capped at 99.

A 50%-covered scan with no findings cannot score above 50%. A missing release or a run with no usable evidence still returns 1% with 0% coverage. This is a transparent ranking heuristic; it has not been calibrated against a labeled dataset and must not be presented as a real-world probability.

## Assessment states

- `ASSESSED`: all expected checks completed.
- `INCOMPLETE`: one or more engines or release assets were not fully checked.
- `NOT_SCANNED`: no stable release was available.
- `SCAN_ERROR`: a technical error affected the run.

These are process states, not install verdicts. The application-level report does not emit `SAFE` or `DANGEROUS`, and the scanner never blocks installation. Detections remain visible in `trust_findings` and `detections`, and reduce the score.

## Accuracy fixes

- Unsupported installable-looking release assets are recorded and reduce coverage. Ancillary release notes, checksums and artwork are excluded from the installable-asset coverage denominator.
- An integrity mismatch invalidates the coverage credit for that asset.
- When GitHub publishes a `sha256:...` digest for a release asset, the downloaded bytes are compared with it. A mismatch invalidates that asset's integrity and coverage credit; absent publisher digests are explicitly reported as `release_digest_status=not_provided`.
- Downloads are restricted to an exact GitHub-host allowlist over HTTPS on the standard port. API tokens are sent only to `api.github.com` and are not forwarded to asset/CDN hosts. The byte limit is enforced while streaming.
- YARA scans only the requested file for single-file scans; it no longer scans sibling files by accident.
- Tool failures, timeouts, missing binaries and malformed Semgrep output cannot be reported as successful clean scans.
- ZIP/APK inspection reads bounded metadata and small entry headers rather than loading the full archive into memory.
- A META-INF certificate file alone does not prove APK signature validity. apksigner performs cryptographic verification; without it, signature state is unverified.
- Release provenance (`release_provenance`) records the release ID, tag, publication metadata, URL, and resolved immutable tag commit SHA; unresolved tags are explicitly marked.
- Before comparing APK signer certificates with the previous stable release, the scanner verifies the previous APK's publisher-provided digest when present. A mismatch becomes a scored supply-chain finding; malformed/unverifiable digests are also surfaced. A missing historical digest is not treated as proof of authenticity.
- Artifact provenance is checked using GitHub CLI's cryptographic verifier. The expected source repository and signer identity are enforced, and the verified statement must bind to the exact SHA-256 of the downloaded bytes. The release tag ref (`refs/tags/<tag>`) is the default source-ref constraint. If a build workflow runs from a branch or uses a reusable workflow in another repository, an explicit signer entry can pin the exact `source_ref` (for example `refs/heads/main`) together with the exact signer repository and workflow path. The source-ref override is optional; wildcard refs and invalid path segments are rejected. Missing CLI, absent/unverifiable attestations, malformed output, or subject mismatch never count as verified and reduce coverage. Lack of an attestation is not proof of malware; it means build provenance could not be established.
- Incomplete/error results are never reused from cache.
- Cache keys include the immutable commit SHA resolved from the release tag and release-asset metadata. If the tag cannot be resolved, cache use is bypassed. Scanner version and scoring-policy changes also invalidate prior entries.

## Output

The report is published at:
`https://raw.githubusercontent.com/Alvandcode/idol-store-catalog/main/security-results.json`

Run manually from GitHub Actions → Idol Security Scan v2 → Run workflow.

## Limitations

APK files are parsed as data only; no application code is executed. The scanner extracts the APK signer certificate SHA-256 fingerprint and, when a previous stable release has a same-named APK, compares the signer sets. A verified signer change is flagged for review; legitimate key rotation is possible, so this alone is not proof of malware. Androguard inspects the binary manifest and bounded DEX strings for sensitive permissions, exported components, debuggable/cleartext flags, dynamic code loading, process execution, SMS/device-identifier/accessibility APIs, and embedded URLs, domains, and IP addresses. DEX analysis is bounded to 32 files, 64 MiB expanded DEX data, and 250,000 strings. These are indicators, not proof of malicious behavior.

This is static and signature-based analysis, not behavioral sandboxing. ClamAV only detects signatures it knows. No finding does not prove an application harmless. The score is a heuristic until calibrated with a representative labeled dataset.

## API Budgets and Trusted Signer Policy

- Outbound GitHub REST attempts are capped at 60 per application scan and enforced by the scanner client; retry attempts consume the same budget.
- Artifact-attestation verification is capped at 20 assets per application.
- Each `gh attestation verify` invocation fetches at most 5 attestation records.
- Release assets are scanned with a maximum concurrency of 2 per application.
- When the attestation budget is exhausted, the asset is still scanned; its attestation status becomes `budget_exhausted` and the corresponding coverage remains incomplete.
- The 60-request counter covers direct scanner-client REST calls. GitHub CLI's internal API requests are separately bounded by the 20 verification invocations and 5 records per invocation; they are not included in the client counter.

To trust a reusable workflow hosted in another repository, edit `scanner-config/trusted-attestation-signers.json` in the scanner repository after review. Example:

```json
{
  "schema_version": 1,
  "repositories": {
    "vendor/application": [
      {
        "repository": "security/build-workflows",
        "workflow": ".github/workflows/release-provenance.yml",
        "source_ref": "refs/heads/main"
      }
    ]
  }
}
```

Every external signer must pin the exact repository and workflow path. An optional exact `source_ref` can be pinned when provenance is generated from a branch rather than the release tag. If omitted, the release tag ref remains the default. Wildcards and invalid ref path segments are rejected. Up to 5 signer identities are accepted per source repository. Workflow paths must be exact YAML files under `.github/workflows/`. If no external signer policy is configured for a source repository, same-repository signing remains the default. An invalid policy fails closed.

## Real Attestation Smoke Test

A manual `Artifact Attestation Real-World Smoke Test` workflow has been added. It checks a GitHub CLI release artifact with known SLSA provenance and a v2rayNG APK from a repository whose Attestations page reports no attestations. It downloads the files and verifies their hashes only; it does not extract or execute either artifact. Run it from Actions using **Run workflow**.

## Dynamic Analysis

Dynamic execution is not implemented. The isolation model, resource limits, network restrictions, VM lifecycle, and deployment acceptance checklist are documented in [the sandbox architecture specification](dynamic-sandbox-architecture.md). Unknown files must not be executed on an ordinary GitHub-hosted runner; dynamic analysis remains unavailable until a dedicated isolated VM service passes the security checklist.

Any real coverage gap marks the assessment `INCOMPLETE`, even when rounding makes the displayed coverage look like 100%.
