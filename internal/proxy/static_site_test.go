package proxy

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"niubwaf/internal/store"
)

func TestStaticSiteUsesNormalWAFPath(t *testing.T) {
	p, st := newShadowTestProxy(t, "http://127.0.0.1:1")
	folder := filepath.Join(st.StaticSitesDir(), "home")
	if err := os.MkdirAll(filepath.Join(folder, "files"), 0700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"index.html": "home page", "private.txt": "private", ".env": "secret", "files/item.txt": "asset"} {
		if err := os.WriteFile(filepath.Join(folder, filepath.FromSlash(name)), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	site := &store.Site{Name: "home", Domain: "static.test", Upstream: "static://home", Enabled: true}
	err := p.EditRuntime(func(edit *store.RuntimeEdit) error {
		if err := edit.CreateSite(site); err != nil {
			return err
		}
		return edit.CreateRule(&store.CustomRule{
			SiteID: site.ID, Name: "limit", Enabled: true,
			Conditions: `[{"field":"path","op":"eq","value":"/private.txt"}]`, Action: "block",
		})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"GET", "/", "home page", http.StatusOK},
		{"HEAD", "/", "", http.StatusOK},
		{"GET", "/files/item.txt", "asset", http.StatusOK},
		{"GET", "/private.txt", "", http.StatusForbidden},
		{"GET", "/files/", "", http.StatusNotFound},
		{"GET", "/.env", "", http.StatusForbidden},
		{"POST", "/", "", http.StatusMethodNotAllowed},
	} {
		w := httptest.NewRecorder()
		p.ServeHTTP(w, httptest.NewRequest(tc.method, "http://static.test"+tc.path, nil))
		if w.Code != tc.status || (tc.status == http.StatusOK && w.Body.String() != tc.body) {
			t.Errorf("%s %s: code = %d, body matches fixture = %v", tc.method, tc.path, w.Code, w.Body.String() == tc.body)
		}
	}
	siteFS := staticSiteFS{base: st.StaticSitesDir(), folder: "home"}
	diagnostics := p.DiagnoseSite(t.Context(), site, true)
	if len(diagnostics.Origins) != 1 || diagnostics.Origins[0].TCP != "not_applicable" || diagnostics.Origins[0].HTTPStatus != 200 {
		t.Errorf("static site diagnostics: %+v", diagnostics)
	}
	if err := os.Remove(filepath.Join(folder, "index.html")); err != nil {
		t.Fatal(err)
	}
	diagnostics = p.DiagnoseSite(t.Context(), site, true)
	if len(diagnostics.Origins) != 1 || diagnostics.Origins[0].HTTPStatus != 404 {
		t.Errorf("missing index diagnostics: %+v", diagnostics)
	}
	if file, err := siteFS.Open(".env"); err == nil {
		file.Close()
		t.Fatal("static-file origin exposed a hidden file")
	}
}
