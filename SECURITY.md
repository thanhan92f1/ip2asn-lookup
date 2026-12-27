# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's
[security advisory form](https://github.com/thanhan92f1/ip2asn-lookup/security/advisories/new)
rather than opening a public issue. Include the version, platform, and a
minimal input file or command line that reproduces the problem.

You should receive an acknowledgement within a week. Once a fix is available
a new release will be published and the advisory disclosed.

## Scope

ip2asn-lookup parses untrusted text datasets and binary database files.
Crashes, out-of-bounds reads, hangs or excessive memory use triggered by
malformed input files are in scope. Inaccurate results caused by the
upstream datasets themselves are not security issues.
