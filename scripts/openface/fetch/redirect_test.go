package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedirectToPlainHTTPRefused(t *testing.T) {
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("plain")) }))
	defer plain.Close()
	var loop string
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/down":
			http.Redirect(w, r, plain.URL, http.StatusFound)
		case "/loop":
			http.Redirect(w, r, loop, http.StatusFound)
		case "/ok":
			http.Redirect(w, r, "/end", http.StatusFound)
		default:
			w.Write([]byte("end"))
		}
	}))
	defer tls.Close()
	loop = tls.URL + "/loop"
	old := client.Transport
	client.Transport = tls.Client().Transport
	defer func() { client.Transport = old }()

	if _, err := get(tls.URL+"/down", 100); err == nil || !strings.Contains(err.Error(), "not https") {
		t.Errorf("redirect to http: %v, want a refusal", err)
	}
	if _, err := get(tls.URL+"/loop", 100); err == nil || !strings.Contains(err.Error(), "10 redirects") {
		t.Errorf("redirect loop: %v, want it stopped", err)
	}
	if data, err := get(tls.URL+"/ok", 100); err != nil || string(data) != "end" {
		t.Errorf("https redirect: %q %v, want it followed", data, err)
	}
}
