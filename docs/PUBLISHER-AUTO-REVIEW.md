# Publisher automatic intake review

## Implemented in this stage

A publisher opens **Issues → ثبت درخواست انتشار برنامه**, supplies a public GitHub repository URL, and receives a detailed report as an issue comment. Editing or reopening the issue reruns the audit.

Checks cover repository access, README, GitHub SPDX license metadata plus a license file, recognizable source files, Android project markers, Gradle application ID/namespace where extractable, and APK assets in recent GitHub Releases. Blocking findings include remediation.

## Safety boundaries

- Publisher source is never cloned, built, installed, imported, or executed.
- The workflow checks out only this trusted catalog repository, never publisher code.
- The workflow has read-only contents permission and issue-comment permission only.
- No catalog file is modified and no app is published by this intake stage.
- A successful result is "eligible_for_catalog_review", not automatic trust or publication.
- Scanner trust percentage remains separate from catalog admission requirements; no safe/unsafe verdict or install blocking is introduced.

## Remaining stages

1. Persistent submission record and publisher-facing status/report view in Android app or hosted API.
2. Full transitive dependency-license inventory and policy evaluation.
3. Isolated reproducible build/attestation verification and APK-to-source provenance.
4. Publisher identity verification and independently evidenced signer enrollment.
5. A narrowly scoped catalog promotion workflow after all proofs, with protected review and no unrestricted publisher write access.
