package proxy

import (
	"net/http"
	"testing"
)

func TestReservedWallboardCookieIsFiltered(t *testing.T) {
	headers := http.Header{
		"Cookie":     {"niub_screen=internal; app=keep"},
		"Set-Cookie": {"niub_screen=internal; Secure; HttpOnly", "app=keep; Path=/"},
	}
	filterProxyCookies(headers, "Cookie", true)
	filterProxyCookies(headers, "Set-Cookie", false)
	if got := headers.Values("Cookie"); len(got) != 1 || got[0] != "app=keep" {
		t.Errorf("forwarded Cookie values: %v", got)
	}
	if got := headers.Values("Set-Cookie"); len(got) != 1 || got[0] != "app=keep; Path=/" {
		t.Errorf("forwarded Set-Cookie values: %v", got)
	}
}
