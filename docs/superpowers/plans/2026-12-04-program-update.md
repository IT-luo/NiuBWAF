# Linux program update preview

1. Verify an Ed25519 release manifest, enforce stable versions and require an explicit source-version allowlist before preparing a package.
2. Extract only the Linux executable from the verified archive. Use a privileged systemd job to back up, switch, verify and roll back.
3. Test manifest rejection, package integrity and Linux switching with a disposable fixture. Leave the automatic timer disabled by default.
