package main

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akvarelo/akvokluzo/internal/firewall/fwtest"
	"github.com/akvarelo/akvokluzo/web"
	"github.com/akvarelo/webkit/browsertest"
)

func serve(t *testing.T, connect bool) string {
	t.Helper()
	srv := httptest.NewServer(routes(fwtest.New(t), web.FS(), "", "", "", slog.New(slog.DiscardHandler)))
	t.Cleanup(srv.Close)
	if connect {
		for _, r := range [][3]string{{"PUT", "/api/config", fwtest.Config}, {"POST", "/api/sync", ""}} {
			req, _ := http.NewRequest(r[0], srv.URL+r[1], strings.NewReader(r[2]))
			resp, err := http.DefaultClient.Do(req)
			if err != nil || resp.StatusCode >= 300 {
				t.Fatal(r[1], resp, err)
			}
			resp.Body.Close()
		}
	}
	return srv.URL
}

func TestPages(t *testing.T) {
	b := browsertest.Open(t)
	url := serve(t, true)
	browsertest.Check(t, b, url, "/", "/log.html", "/settings.html#firewall", "/settings.html#syslog")

	p := b.Page(t, 1500, 900)
	p.Go(url + "/")
	p.Wait("document.querySelectorAll('#rules-body tr').length >= 5")
	// on its own: no launcher, no logout
	p.Wait("document.getElementById('btn-apps').hidden && document.getElementById('btn-logout').hidden")
	p.NoErrors()

	// lines without a rule: replay shows where they land
	p.Click("#replay-all")
	p.Wait("document.querySelectorAll('#unmatched-body details').length == 2")
	p.Wait("document.querySelector('#unmatched-body .fw-warn') != null")
	// the rule texts of a rule, and from there to its lines
	p.Click("#rules-body tr[data-ref='out-1'] td:nth-child(8)")
	p.Wait("document.querySelector('#fw-hits a[href*=\"pattern=\"]') != null")
	p.NoErrors()

	p.Go(url + "/log.html?src=10.0.1.5&port=22")
	p.Wait("document.querySelectorAll('#log-body tr').length == 200 && document.querySelector('[name=src]').value == '10.0.1.5'")
	p.Wait("document.querySelectorAll('header').length == 1 && document.querySelector('.topbar nav a.on').textContent == 'Syslog'")
	p.Click("#log-body tr td:nth-child(3)")
	p.Wait("document.querySelector('#log-body .fw-raw').textContent.includes('mac=')")
	p.Click("#log-raw")
	p.Wait("document.querySelectorAll('#log-body .fw-raw').length == 200")
	p.NoErrors()
}

// Without a firewall the page says what to do.
func TestNotConnected(t *testing.T) {
	b := browsertest.Open(t)
	p := b.Page(t, 1500, 900)
	p.Go(serve(t, false) + "/")
	p.Wait("document.getElementById('no-conn').checkVisibility()")
}
