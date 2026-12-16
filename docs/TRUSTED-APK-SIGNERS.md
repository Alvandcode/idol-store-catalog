# Trusted APK signer baseline

## Purpose

The scanner already verifies APK signatures and compares a release with the
previous stable release. This policy adds a longer-lived, owner-reviewed
publisher baseline so a signer change is visible even when it occurs on the
first scanned release or after the previous release is unavailable.

## Policy file

Maintain `scanner-config/trusted-apk-signers.json`:

```json
{
  "schema_version": 1,
  "repositories": {
    "publisher/example-app": {
      "package_name": "com.publisher.example",
      "approved_signer_sets": [
        ["64-character-lowercase-sha256-certificate-fingerprint"]
      ],
      "reviewed_at": "2026-12-15",
      "evidence_url": "https://publisher.example/official-release-or-key-rotation-notice"
    }
  }
}
```

- The key is the exact GitHub `owner/repository`.
- `package_name` binds the policy to the Android application ID.
- Each approved signer set contains the complete set of signing certificate
  SHA-256 fingerprints. Multiple sets are allowed only for explicitly
  reviewed signing-key rotation.
- `reviewed_at` and an HTTPS `evidence_url` record the basis for approval.
- Unknown repositories are never auto-enrolled.

## Results

- `match`: verified APK signer set and package name match the approved baseline.
- `mismatch`: the signer set differs from the approved set.
- `package_mismatch`: the APK package name differs from the baseline.
- `not_enrolled`: no owner-reviewed baseline exists.
- `unverified`: APK signing evidence is missing or could not be verified.
- `policy_error` / `policy_missing`: policy is malformed or unavailable.

Mismatches and missing baselines affect the trust percentage and appear in
scanner findings. They are advisory signals only: the scanner does not add an
install/deny verdict and does not block the user's download or installation.

## Enrollment and key rotation

Never populate a baseline by copying the first fingerprint the scanner sees.
An owner must independently verify the official publisher/release and review
the fingerprint before adding it. For a legitimate key rotation, add the new
complete signer set with a fresh review date and official evidence URL. Remove
the old set only after the transition is confirmed.

## Trust boundary

This is an owner-maintained policy stored in the catalog repository. It
protects against unexpected publisher-key changes while the policy and its
review process remain trusted. It is not a separate cryptographic signature
over the policy file; a simultaneous compromise of catalog write access and
the policy can alter the baseline. Branch protection and review of policy
changes remain part of the trust boundary.
