# Coraza v3.9.0 in NiuBWAF

Based on [upstream Coraza v3.9.0](https://github.com/corazawaf/coraza/releases/tag/v3.9.0), under the included Apache 2.0 license.

Unkeyed collection lookups use smaller candidates, and built-in concatenated collections reuse the first result slice when it has fresh storage. Transaction-local rule target exclusions store just the written variable and matcher. Exclusion matching against split variables, chain lookup, deduplication and copying of shared exception slices follow the upstream implementation.

From the NiuBWAF root, verify with `go test github.com/corazawaf/coraza/v3/internal/collections ./...`.
