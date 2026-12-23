# Coraza in NiuBWAF

NiuBWAF vends no engine patches with Coraza v3.9.0. The build uses the official Go module and the corresponding recommended configuration. OWASP CRS remains pinned independently at v4.25.3 LTS.

Earlier revisions carried additional collection allocation changes against Coraza v3.8.1. Those changes remain in Git history. The v3.9.0 engine includes its upstream collection fixes without the old local overrides.

NiuBWAF enables regex prefiltering only for the CRS files pinned by checksum in `internal/engine/crs_prefilter.go`. The same files can use an additional punctuation check for long ASCII values. It proves when a match is impossible and otherwise calls Coraza's original regex operator, including capture handling. The adapter also skips the whitespace transformation for ASCII text that is already normalized and delegates other cases to Coraza. Recheck these assumptions and the parity tests before upgrading Coraza or expanding the checksum list.
