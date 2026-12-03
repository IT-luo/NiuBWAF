# Coraza v3.8.1 in NiuBWAF

This directory contains the build sources and collection tests from Coraza v3.8.1, plus a local collection allocation optimization. See the [upstream release](https://github.com/corazawaf/coraza/releases/tag/v3.8.1) and the included Apache 2.0 license.

Unkeyed map lookups allocate smaller candidates. Coraza still creates complete match records when a rule matches. Concatenation adopts the first result slice only for built-in collections that return fresh storage. Lookup order, variable labels, captures and match metadata follow the existing interfaces.

From the NiuBWAF root, verify changes with `go test github.com/corazawaf/coraza/v3/internal/collections ./...`. When refreshing the pinned module, compare the upstream implementation before carrying the local collection changes forward.
