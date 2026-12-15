# Automated Publisher Submission

Publishers submit a public GitHub repository by opening an issue titled
`[publisher-submit] <app-name>` and including the repository URL. The
`Publisher Auto-Review` workflow evaluates the repository and posts a
structured report in the issue. If all current mandatory checks pass, the
workflow adds the application to `apps.json`; duplicate package names are
rejected rather than overwritten.

## Publisher manifest

Add `idol-store.json` to the repository root:

```json
{
  "schema_version": 1,
  "name": "Example App",
  "developer": "Example Publisher",
  "category": "Tools",
  "description": "A concise description of the application.",
  "package_name": "org.example.application",
  "license_spdx": "GPL-3.0",
  "icon_url": "https://example.org/icon.png",
  "website": "https://example.org",
  "privacy_policy_url": "https://example.org/privacy"
}
```

All fields above are required. The `license_spdx` value must match GitHub's
detected root-repository license and be in the current supported allowlist.
The root license file must be recognizable by GitHub.

## Automated checks

- Public, active, non-archived GitHub repository.
- README and Android Gradle application source.
- Valid publisher manifest and HTTPS metadata links.
- Recognized root LICENSE and exact SPDX match.
- Unique Android application ID extracted from Gradle source and matching
  the manifest.
- Latest stable GitHub Release contains APK assets.
- Every inspected APK has a cryptographically valid Android signature and
  its manifest package name matches the publisher manifest.

The intake process reads repository data and APK bytes only. It never runs
publisher code, Gradle tasks, shell scripts, build hooks, or downloaded
executables. Archive extraction uses the scanner's traversal, symlink, and
zip-bomb protections.

## Important limitations

A valid APK signature proves cryptographic integrity under the signing
certificate; it does not independently prove that the certificate belongs
to the claimed publisher. Publisher-controlled signing evidence / verified
build provenance is a separate trust signal and is not inferred from an APK.
The first version also checks the repository's root license; it does not yet
resolve every transitive dependency license. Those limitations are disclosed
in the report and must not be represented as completed checks.

The existing trust percentage remains advisory. It is not used as an
installation verdict or as a minimum threshold for publisher intake. Store
eligibility is based on explicit metadata, source identity, release, and
artifact-integrity requirements.

## Resubmission

When checks fail, the issue remains open and the publisher receives one
finding per missing or mismatched item, including a remediation instruction.
After fixing the repository, the publisher edits the issue and resubmits the
repository URL; the workflow runs again. The issue can be closed by the
publisher to abandon the request.
