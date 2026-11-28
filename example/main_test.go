package main

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestLoginBindsCallbackToBrowser(t *testing.T) {
	start := httptest.NewRecorder()
	loginHandler(start, httptest.NewRequest(http.MethodGet, "/login", nil))
	cookies := start.Result().Cookies()
	if start.Code != http.StatusFound || len(cookies) != 1 || !cookies[0].HttpOnly {
		t.Fatal("expected a temporary redirect and a login state cookie")
	}
	destination, err := url.Parse(start.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	callback, err := url.Parse(destination.Query().Get("openid.return_to"))
	if err != nil {
		t.Fatal(err)
	}
	query := callback.Query()
	if len(cookies[0].Value) != 64 || query.Get("state") != cookies[0].Value {
		t.Fatal("expected cookie state in the OpenID return URL")
	}
	query.Set("openid.mode", "id_res")
	query.Set("openid.return_to", callback.String())
	response := httptest.NewRecorder()
	loginHandler(response, httptest.NewRequest(http.MethodGet, "/login?"+query.Encode(), nil))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("callback without state cookie returned %d", response.Code)
	}
}
