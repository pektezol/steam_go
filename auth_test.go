package steam_go

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestOpenIDConfiguredOrigin(t *testing.T) {
	r := httptest.NewRequest("GET", "http://internal/login/openid.docs?state=abc&next=openid.help&openid.mode=id_res", nil)
	r.Header.Set("X-Forwarded-Host", "forwarded.example")
	id := NewOpenIDWithOrigin(r, "https://public.example")
	login, err := url.Parse(id.AuthUrl())
	if err != nil {
		t.Fatal(err)
	}
	callback := login.Query().Get("openid.return_to")
	want := "https://public.example/login/openid.docs?next=openid.help&state=abc"
	if callback != want || !id.matchesReturnURL(callback) {
		t.Fatalf("unexpected callback %q, want %q", callback, want)
	}
	if id.matchesReturnURL("https://internal/login/openid.docs?state=abc") {
		t.Fatal("accepted the internal hostname")
	}
}

func TestOpenIDConfiguredOriginPort(t *testing.T) {
	r := httptest.NewRequest("GET", "/login", nil)
	for _, tc := range []struct {
		origin string
		valid  bool
	}{
		{"https://public.example:65535", true},
		{"https://public.example:65536", false},
		{"https://[::1]:8443", true},
		{"https://[::1]:65536", false},
	} {
		if got := NewOpenIDWithOrigin(r, tc.origin).AuthUrl() != ""; got != tc.valid {
			t.Errorf("AuthUrl() nonempty for %q = %t, want %t", tc.origin, got, tc.valid)
		}
	}
}

func TestVerificationResponse(t *testing.T) {
	for _, test := range []struct {
		fields string
		valid  bool
	}{
		{"\nis_valid:true\n", true},
		{"\nis_valid:false\n", false},
		{"\n", false},
		{"", false},
		{"\nis_valid:true\nis_valid:false\n", false},
	} {
		if got := validVerificationResponse("ns:" + openNS + test.fields); got != test.valid {
			t.Errorf("validVerificationResponse(%q) = %t", test.fields, got)
		}
	}
}

func TestNonceStore(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := nonceStore{expires: make(map[string]time.Time)}
	nonce := now.Format(nonceTimeLayout) + "sample"
	if !store.accept(nonce, now) || store.accept(nonce, now) {
		t.Fatal("expected nonce to be accepted only once")
	}
	later := now.Add(nonceLifetime + time.Second)
	if store.accept(nonce, later) {
		t.Fatal("accepted expired nonce")
	}
	if !store.accept(later.Format(nonceTimeLayout), later) || len(store.expires) != 1 {
		t.Fatal("expected replacement of expired nonce")
	}
}

func TestNonceStoreReclaimsExpiredEntriesAtCapacity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	store := nonceStore{
		expires:     make(map[string]time.Time, maxRememberedNonces),
		nextCleanup: now.Add(time.Minute),
	}
	livePrefix := now.Add(-time.Second).Format(nonceTimeLayout)
	for i := 0; i < maxRememberedNonces-1; i++ {
		store.expires[livePrefix+strconv.Itoa(i)] = now.Add(nonceLifetime - time.Second)
	}
	expired := now.Add(-nonceLifetime - time.Second)
	store.expires[expired.Format(nonceTimeLayout)] = expired.Add(nonceLifetime)

	if !store.accept(now.Format(nonceTimeLayout)+"fresh", now) {
		t.Fatal("rejected a fresh nonce despite an expired entry")
	}
	if store.accept(now.Format(nonceTimeLayout)+"another", now) {
		t.Fatal("accepted a fresh nonce while all entries were live and the store was full")
	}
}

func TestValidateAndGetID(t *testing.T) {
	old := steamHTTPClient
	t.Cleanup(func() { steamHTTPClient = old })
	steamHTTPClient = &http.Client{Transport: testTransport(func(req *http.Request) (*http.Response, error) {
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		if req.URL.String() != steamLogin || req.Method != http.MethodPost ||
			req.PostForm.Get("openid.mode") != "check_authentication" {
			t.Fatal("unexpected direct verification request")
		}
		body := "ns:" + openNS + "\nis_valid:true\n"
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
	const steamID = "76561198000000000"
	identity := "https://steamcommunity.com/openid/id/" + steamID
	now := time.Now().UTC()
	// A fresh store keeps repeated test runs independent.
	oldNonces := acceptedNonces
	acceptedNonces = &nonceStore{expires: make(map[string]time.Time)}
	t.Cleanup(func() { acceptedNonces = oldNonces })
	query := url.Values{
		"state":                 {"session"},
		"openid.mode":           {"id_res"},
		"openid.ns":             {openNS},
		"openid.op_endpoint":    {steamLogin},
		"openid.return_to":      {"https://public.example/login?state=session"},
		"openid.response_nonce": {now.Format(nonceTimeLayout) + "sample"},
		"openid.assoc_handle":   {"handle"},
		"openid.claimed_id":     {identity},
		"openid.identity":       {identity},
		"openid.signed":         {"op_endpoint,return_to,response_nonce,assoc_handle,claimed_id,identity"},
		"openid.sig":            {"signature"},
	}
	req := httptest.NewRequest("GET", "/login?"+query.Encode(), nil)
	id := NewOpenIDWithOrigin(req, "https://public.example")
	got, err := id.ValidateAndGetID()
	if err != nil || got != steamID {
		t.Fatalf("unexpected verification result %q, %v", got, err)
	}
}
