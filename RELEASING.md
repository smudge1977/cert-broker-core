# Releasing cert-broker-core

## Version policy

Releases follow semantic versioning. `v1.x` is the stable API line. Patch releases contain compatible fixes, documentation, and operational improvements; new backward-compatible behavior uses a minor release; breaking API or configuration changes require a major release.

## Prerequisites

- The proposed release commit is on `main`.
- Required CI checks pass.
- `CHANGELOG.md` has a heading matching the version without the leading `v`.
- The release is reviewed for dependency, secret, and prohibited-reference regressions.
- The repository and package visibility are appropriate for the intended audience.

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
6. Record the resulting image digest and pin deployments to that digest where possible.

The workflow publishes `VERSION`, `vVERSION`, and `latest` tags. Version tags and digests are deployment artifacts; `latest` is convenience only.

## Rollback

Deployments should retain the previous immutable digest. Roll back by repinning the previous digest; do not retag an already-published version. If a release is unsafe, remove or mark its GitHub Release and package version as appropriate, issue a fixed patch release, and document the incident.

## Package access

GitHub Container Registry package visibility and repository visibility must be configured intentionally. Private packages require deployment identities with package read access. Do not make a release public unless the source, package, dependencies, and release notes have been reviewed for confidential information.

## Development builds

Pull requests and normal branch pushes build a local CI image only. They must never authenticate to or publish into GHCR.
