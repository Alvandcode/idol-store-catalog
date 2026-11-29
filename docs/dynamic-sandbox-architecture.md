# Dynamic Analysis Sandbox — Security Architecture

**Status: design specification only. Dynamic execution is not implemented.**

The current scanner performs static analysis only. It must not execute downloaded APKs, EXEs, archives, scripts, installers, or other release assets on a normal GitHub-hosted Actions runner. A future dynamic-analysis service must be deployed as a separate security boundary before any sample is executed.

## 1. Trust boundary and deployment model

- Keep the catalog scanner and its GitHub token in the orchestration environment.
- Run each sample in a disposable micro-VM on a dedicated sandbox host or cloud account. Firecracker or a similarly strong hardware-virtualization boundary is preferred.
- Do not treat a privileged Docker container, nested container, or ordinary GitHub-hosted runner as an adequate substitute for a disposable VM.
- The sandbox worker receives the artifact bytes plus the expected SHA-256 digest. It does not receive a GitHub token, repository write credential, signing key, deployment secret, or user account credential.
- The worker verifies the digest again before analysis and reports the digest with every result.

## 2. Isolation controls

Every execution must start from a clean, immutable baseline and be destroyed after one sample.

- No shared host directories, host Docker socket, clipboard, USB passthrough, persistent home directory, or writable shared cache.
- No host networking. Network access is disabled by default.
- If a test requires network behavior, route it through a separate controlled egress proxy with explicit destination allow-lists, DNS logging, and blocks for loopback, RFC1918, link-local, cloud metadata, internal control planes, and private service ranges.
- Apply seccomp, AppArmor/SELinux, cgroup limits, read-only base images, and a non-root guest identity.
- Use an Android emulator image with a pinned AOSP baseline for APK behavior. Reset the emulator snapshot after each sample.
- Disable access to real SIMs, personal accounts, production services, and real user data.

## 3. Resource and time limits

Initial conservative defaults, to be tuned using representative samples:

| Resource | Initial limit |
|---|---:|
| Concurrent samples | 2 per worker |
| CPU | 2 vCPU per sample |
| RAM | 4 GiB per sample |
| Writable disk | 4 GiB, ephemeral |
| Wall-clock runtime | 180 seconds |
| Network | Disabled unless an approved test profile is selected |
| Artifact input | 700 MiB maximum |
| Retention | Destroy VM and writable disk after report export |

A supervisor outside the guest must enforce hard timeouts and terminate the VM if limits are exceeded. Guest-side self-reporting is not sufficient.

## 4. Instrumentation and evidence

Collect only bounded, security-relevant observations:

- process tree, executable hashes, command-line metadata, and process termination;
- file writes, persistence locations, service registration, and permission changes;
- DNS queries, attempted connections, destination IPs, ports, and protocol metadata;
- Android package/component launches, permission prompts, and selected system events;
- emulator crashes, timeouts, resource exhaustion, and sandbox escape indicators.

Do not collect unrelated personal data. Redact secrets and tokens from logs. Store the artifact SHA-256, sandbox image version, policy version, timestamps, and evidence references with each result.

## 5. Result contract

Dynamic analysis is an independent evidence source and must never silently replace static findings.

Suggested states:

- `not_configured`: no sandbox service is configured;
- `queued`: accepted but not yet executed;
- `completed`: execution ended and evidence was collected;
- `timeout`: the supervisor stopped the sample at the time limit;
- `sandbox_error`: the worker failed or isolation could not be established;
- `not_applicable`: the file type is not supported by the selected runtime.

A timeout, unavailable worker, unsupported format, or incomplete telemetry reduces coverage. A clean run is not proof that an application is safe. Findings remain evidence for user review; installation remains the user's decision.

## 6. Deployment acceptance checklist

Do not enable dynamic execution until all items are satisfied:

1. Separate cloud account/project and dedicated worker identity.
2. Hardware virtualization verified; no fallback to ordinary containers.
3. No credentials or secrets mounted into the guest.
4. Network-deny policy and metadata/private-range blocks tested from inside the guest.
5. Host/guest escape tests and incident kill-switch reviewed.
6. Resource quotas and forced VM destruction tested.
7. Artifact digest verified before and after transfer.
8. Logs sanitized, bounded, and retained under a documented policy.
9. A red-team review of the worker/orchestrator boundary completed.
10. A manual feature flag and operator kill-switch exist.

**Implementation decision:** Until the isolated worker infrastructure exists and passes this checklist, the scanner must continue to report dynamic analysis as unavailable/not implemented. Do not execute samples on the existing security-scan workflow.
