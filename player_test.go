package steam_go

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

type testTransport func(*http.Request) (*http.Response, error)

func (f testTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestGetPlayerSummaries(t *testing.T) {
	old := steamHTTPClient
	t.Cleanup(func() { steamHTTPClient = old })
	for _, test := range []struct {
		name    string
		status  int
		body    string
		success bool
	}{
		{"player", 200, `{"response":{"players":[{"steamid":"123"}]}}`, true},
		{"empty", 200, `{"response":{"players":[]}}`, false},
		{"upstream error", 403, `denied`, false},
		{"oversized", 200, strings.Repeat(" ", maxSteamResponse+1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			const apiKey = "key&with+symbols"
			steamHTTPClient = &http.Client{Transport: testTransport(func(req *http.Request) (*http.Response, error) {
				if req.URL.Scheme != "https" || req.URL.Host != "api.steampowered.com" ||
					req.URL.Query().Get("key") != apiKey || req.URL.Query().Get("steamids") != "123" {
					t.Error("unexpected Steam request")
				}
				return &http.Response{StatusCode: test.status, Body: io.NopCloser(strings.NewReader(test.body))}, nil
			})}
			player, err := GetPlayerSummaries("123", apiKey)
			if test.success {
				if err != nil || player == nil || player.SteamId != "123" {
					t.Fatalf("unexpected result %v, %v", player, err)
				}
			} else if err == nil || player != nil || strings.Contains(err.Error(), apiKey) {
				t.Fatalf("unexpected result %v, %v", player, err)
			}
		})
	}
}
