package web

import (
	"embed"
	"encoding/base64"
)

//go:embed index.html intel-live.js reputation.js app.js theme.js style.css screen.html screen-events.js echarts.min.js topojson-client.min.js world-110m.js china-standard-gs2023-2762.jpg
//go:embed incident-operations.js incident-operations.css ip-policy.js site-diagnostics.js alert-subscriptions.js
//go:embed echarts-notices.txt
//go:embed backup-panel.js
//go:embed runtime-versions.js
//go:embed brand-logo.png brand-icon.svg favicon.ico
var FS embed.FS

//go:embed brand-icon.svg
var brandIcon []byte

var brandIconDataURI = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(brandIcon)

// BrandIconDataURI returns the embedded mark for pages served on protected sites.
func BrandIconDataURI() string {
	return brandIconDataURI
}
