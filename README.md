# Secure SBOM GitHub Action

[![GitHub release](https://img.shields.io/github/v/release/shiftleftcyber/secure-sbom-action)]()
[![License](https://img.shields.io/github/license/shiftleftcyber/secure-sbom-action)]()

The Secure SBOM GitHub Action signs and verifies Software Bill of Materials (SBOMs) and cryptographic digests
using the SecureSBOM API from [ShiftLeftCyber](https://shiftleftcyber.io).

This enables organizations to cryptographically attest to the integrity of SBOMs generated during CI/CD pipelines.

# Features

- Sign SBOMs using SecureSBOM managed keys
- Verify signed SBOMs during CI/CD
- Sign cryptographic digests when sending full SBOMs is not practical
- Sign and verify SBOM attestations that bind an SBOM to the exact artifact it describes
- Supports CycloneDX SBOMs
- Supports v1 and v2 SecureSBOM APIs
- Backwards compatible with legacy inputs

# Example Workflows

## Sign an SBOM

```yaml
name: Sign SBOM

on: [push]

jobs:
  sign:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v4

      - name: Sign SBOM
        uses: shiftleftcyber/secure-sbom-action@v2
        with:
          secure_sbom_api_key: ${{ secrets.SECURE_SBOM_API_KEY }}
          secure_sbom_signing_key_id: ${{ vars.SECURE_SBOM_KEY_ID }}
          secure_sbom_action: sign_sbom
          sbom_file: ./sbom.json
```

After signing, the action produces:

`sbom.signed.json`

## Verify a Signed SBOM

```yaml
name: Verify SBOM

on: [push]

jobs:
  verify:
    runs-on: ubuntu-latest

    steps:
      - uses: actions/checkout@v4

      - name: Verify SBOM
        uses: shiftleftcyber/secure-sbom-action@v2
        with:
          secure_sbom_api_key: ${{ secrets.SECURE_SBOM_API_KEY }}
          secure_sbom_signing_key_id: ${{ vars.SECURE_SBOM_KEY_ID }}
          secure_sbom_action: verify_sbom
          sbom_file: ./sbom.signed.json
```

## Sign a Digest

Some environments cannot send full SBOMs to external services.
In these cases you can sign a SHA256 digest instead.

```bash
digest=$(openssl dgst -sha256 -binary sbom.json | base64)
```

GitHub Workflow

```yaml
- name: Sign Digest
  uses: shiftleftcyber/secure-sbom-action@v2
  with:
    secure_sbom_api_key: ${{ secrets.SECURE_SBOM_API_KEY }}
    secure_sbom_signing_key_id: ${{ vars.SECURE_SBOM_KEY_ID }}
    secure_sbom_action: sign_digest
    digest: ${{ steps.generate_digest.outputs.digest }}
```

## Sign an SBOM Attestation

An attestation signs the SBOM together with the SHA-256 digest of the artifact
it describes, so a valid SBOM cannot be presented beside the wrong release.
It needs an **attestation key** (`key_type: "attestation"`). A standard signing
key is rejected with `key_purpose_mismatch`.

```yaml
- name: Sign SBOM Attestation
  id: attest
  uses: shiftleftcyber/secure-sbom-action@v2
  with:
    secure_sbom_api_key: ${{ secrets.SECURE_SBOM_API_KEY }}
    secure_sbom_signing_key_id: ${{ vars.SECURE_SBOM_ATTESTATION_KEY_ID }}
    secure_sbom_action: sign_attestation
    sbom_file: target/app.cdx.json
    artifact_file: target/app.jar          # hashed for the subject digest
    # attestation_subject_name: app.jar    # defaults to the artifact file name
    # attestation_subject_digest: <sha256> # instead of artifact_file, e.g. an image digest
    # predicate_signature: none            # none (default), embedded or detached

- run: echo "Attestation written to ${{ steps.attest.outputs.attestation_file }}"
```

## Verify an SBOM Attestation

Verify against the artifact **you** are about to use. The step fails when the
attestation does not verify, and `verification_code` says why
(for example `subject_mismatch` for a different artifact, or
`signature_invalid` for a changed attestation).

```yaml
- name: Verify SBOM Attestation
  id: verify
  uses: shiftleftcyber/secure-sbom-action@v2
  with:
    secure_sbom_api_key: ${{ secrets.SECURE_SBOM_API_KEY }}
    secure_sbom_signing_key_id: ${{ vars.SECURE_SBOM_ATTESTATION_KEY_ID }}
    secure_sbom_action: verify_attestation
    attestation_file: target/app.cdx.attestation.json
    artifact_file: target/app.jar          # or expected_digest: <sha256>
```

# Inputs

| Name                         | Description                                         | Required                         |
| ---------------------------- | --------------------------------------------------- | -------------------------------- |
| `secure_sbom_api_key`        | Preferred API key for SecureSBOM authentication     | ✅                                |
| `secure_sbom_signing_key_id` | Preferred key ID used for signing or verifying      | ✅                                |
| `secure_sbom_action`         | Action to perform (`sign`, `verify`, `sign_digest`, `sign_attestation`, `verify_attestation`) | ❌ (default `sign`)               |
| `sbom_file`                  | Path to SBOM file for signing or verification       | Required for `sign`, `verify` and `sign_attestation` |
| `digest`                     | Base64 encoded SHA256 digest                        | Required for `sign_digest`       |
| `artifact_file`              | Artifact to hash for the attestation subject (sign) or expected digest (verify) | `sign_attestation` / `verify_attestation`: this or a digest |
| `attestation_subject_name`   | Artifact name (defaults to the `artifact_file` name) | `sign_attestation` with `attestation_subject_digest` |
| `attestation_subject_digest` | Artifact SHA-256, 64 hex characters                 | `sign_attestation`: this or `artifact_file` |
| `expected_digest`            | SHA-256 of the artifact you are about to use        | `verify_attestation`: this or `artifact_file` |
| `attestation_file`           | Attestation output (sign) or input (verify)          | Required for `verify_attestation` |
| `predicate_signature`        | Extra SBOM signature: `none` (default), `embedded`, `detached` | ❌ |
| `predicate_signature_file`   | Detached SBOM signature file (detached mode only)   | ❌ |
| `secure_sbom_api_url`        | Optional SecureSBOM API base URL                    | ❌                                |
| `secure_sbom_use_v1_api`     | Use legacy v1 SBOM API instead of v2                | ❌                                |

# Outputs

Set by `sign_attestation` and `verify_attestation`:

| Name                       | Description                                                         |
| -------------------------- | ------------------------------------------------------------------- |
| `attestation_file`         | Path of the written attestation (sign)                              |
| `predicate_signature_file` | Path of the detached SBOM signature (sign, detached mode)           |
| `statement_sha256`         | SHA-256 of the signed statement; the same value on sign and verify |
| `subject_digest`           | The artifact SHA-256 that was signed or checked                     |
| `verified`                 | `true` or `false` (verify)                                          |
| `verification_code`        | Why verification failed, for example `subject_mismatch` (verify)    |

# Deprecated Inputs (Still Supported)

The following legacy inputs are still supported for backwards compatibility:

| Deprecated Input | Replacement                  |
| ---------------- | ---------------------------- |
| `api_key`        | `secure_sbom_api_key`        |
| `key_id`         | `secure_sbom_signing_key_id` |
| `action`         | `secure_sbom_action`         |
| `api_url`        | `secure_sbom_api_url`        |

When deprecated inputs are used, the action logs a warning.

# API Versions

The action uses SecureSBOM API v2 by default.

To force use of the legacy API:

```yaml
secure_sbom_use_v1_api: true
```

# Output Files

When signing SBOMs, the action produces:

`<input>.signed.<ext>`

Example:

`sbom.json → sbom.signed.json`

When signing attestations, the action writes the attestation (a DSSE envelope)
to `attestation_file`, or by default:

`<input>.attestation.json`

Example:

`app.cdx.json → app.cdx.attestation.json`

In `detached` mode it also writes the SBOM signature to
`<attestation>.predicate-signature`; pass it to `verify_attestation` as
`predicate_signature_file`.

# SecureSBOM Platform

SecureSBOM provides a cloud-native service for signing and verifying SBOMs used in modern software supply chain
security.

Capabilities include:
- SBOM signing
- signature verification
- CI/CD integrations
- key management
- supply chain integrity validation

Learn more:
https://shiftleftcyber.io

# Security Best Practices 

Always store API keys in GitHub Secrets:

`Settings → Secrets → Actions`

Example:

```bash
SECURE_SBOM_API_KEY
```

# License

Apache-2.0

© ShiftLeftCyber
