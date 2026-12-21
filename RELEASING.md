# Releasing cert-broker-core

## Version policy

Releases follow semantic versioning. `v1.x` is the stable API line. Patch releases contain compatible fixes, documentation, and operational improvements; new backward-compatible behavior uses a minor release; breaking API or configuration changes require a major release.

## Prerequisites

- The proposed release commit is on `main`.
- Required CI checks pass.
- `CHANGELOG.md` has a heading matching the version without the leading `v`.
- The release is reviewed for dependency, secret, and prohibited-reference regressions.
- The repository and package visibility are appropriate for the intended audience.

## Dry run

Before creating a release tag, run the **Release container** workflow manually on
the intended commit. Its manual-dispatch path runs the tests and builds both
release platforms without registry credentials, publication, or attestations.
Inspect the workflow result and fix any failures before tagging. This dry run
does not validate publication, registry permissions, or attestations.

## Release steps

1. Update `CHANGELOG.md` for the release version.
2. Merge all release changes into `main`.
3. Create an annotated tag from that main commit:

   ```sh
   git tag -a v1.0.1 -m 'cert-broker core 1.0.1'
   git push origin v1.0.1
   ```

4. The `Release container` workflow validates the tag, tests the source, and publishes a multi-architecture image to:

   ```text
   ghcr.io/smudge1977/cert-broker-core
   ```

5. Create or verify the GitHub Release associated with the tag.
6. Record the resulting image digest and require consumers to pin and verify that
   digest before deployment. An actual deployment consumer has not yet been
   identified, so this verification remains outstanding.

The workflow publishes `VERSION`, `vVERSION`, and `latest` tags. Version tags and digests are deployment artifacts; `latest` is convenience only.

## Rollback

The `project-admins` role owns incident response, release rollback, and
communication to affected operators. Retain the previous verified immutable
digest and roll back by repinning it; do not retag an already-published version.
If an image or credential may be compromised, contain access, revoke and rotate
affected credentials, assess exposed deployments, and privately coordinate
remediation with affected operators. Mark an unsafe release or package version
as appropriate, publish a fixed release, and document the incident without
disclosing credentials. Escalate unresolved incidents to `project-admins`.

## Image provenance

Verify the GitHub provenance attestation against the exact digest before deploying:

```sh
gh attestation verify oci://ghcr.io/smudge1977/cert-broker-core@sha256:DIGEST \
  --repo smudge1977/cert-broker-core
```

Replace `DIGEST` with the published digest; use that same digest in the deployment.
The image build emits an SBOM, but an independently verified consumer procedure
for it is still required. A mutable tag such as `latest` does not replace digest
pinning.

## Package access

GitHub Container Registry package visibility and repository visibility must be configured intentionally. Private packages require deployment identities with package read access. Do not make a release public unless the source, package, dependencies, and release notes have been reviewed for confidential information.

## Development builds

Pull requests and normal branch pushes build a local CI image only. They must never authenticate to or publish into GHCR.
