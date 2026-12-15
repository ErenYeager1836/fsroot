# Releasing

1. Bump `__version__` in `src/fsroot/__init__.py` and add a CHANGELOG entry.
2. Merge to `main` with CI green.
3. Publish a GitHub release whose tag is `v<version>` (for example `v0.1.0`).
   `release.yml` checks that the tag matches the version, builds the sdist and
   wheel, and uploads them to PyPI with trusted publishing (environment
   `pypi`, no API token).

One-time PyPI setup: add a pending trusted publisher for project `fsroot`,
owner `ErenYeager1836`, repository `fsroot`, workflow `release.yml`,
environment `pypi`.
