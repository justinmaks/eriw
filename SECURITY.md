# Security

Report vulnerabilities privately through
[GitHub security advisories](https://github.com/justinmaks/eriw/security/advisories/new), not in a public issue.
Only the latest release gets fixes.

eriw often runs as root and reads data that strangers control. What it does about that:

- Packets, pcap files, recordings and `/proc` are treated as hostile. The decoders are fuzzed, and lengths, table sizes
  and file sizes are limited.
- Control characters are removed from all outside text before it reaches the terminal.
- It is read-only, listens on no port and has no telemetry or self-update.
- Output files are created with mode 0600. Existing files and symbolic links are never written to.
- Other programs are run only on macOS, by absolute path and without a shell.

Verify a release with its `checksums.txt`, or with
`gh attestation verify FILE --repo justinmaks/eriw`.
