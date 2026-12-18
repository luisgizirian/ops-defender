# Releases

No versioned release is currently published. The project is experimental, and
releases should not be interpreted as production certification.

## Versioning

Use semantic version tags in the form `vMAJOR.MINOR.PATCH`. Until a `1.0.0`
release, use `0.y.z` versions and treat minor-version changes as potentially
incompatible. Add user-facing changes to [CHANGELOG.md](../CHANGELOG.md).

## Publishing

Pushing a `v*.*.*` tag triggers the release workflow. It builds the container
for Linux AMD64 and ARM64, publishes it to GitHub Container Registry, and
creates a GitHub Release with generated notes. No image is published until a
maintainer creates and pushes a version tag.

Review tests, security considerations, and documentation before tagging. For
a stable version, users can pull `ghcr.io/luisgizirian/ops-defender:<version>`
after the release workflow completes.
