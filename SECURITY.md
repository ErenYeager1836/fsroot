# Security policy

fsroot is a security boundary, so reports are welcome and handled first.

## Reporting

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/ErenYeager1836/fsroot/security/advisories/new),
not in public issues. Include the platform, the backend (`fsroot info`), and
a path or archive that reproduces it.

You will get an answer within 7 days. Fixes ship as a patch release with a
GitHub security advisory and a CVE where it applies.

## Scope

In scope: any way to make a `Root` method or the archive extractor read,
write, create, delete or change metadata of a file outside the root, beyond
the limits listed in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Supported versions

The latest minor release gets fixes.
