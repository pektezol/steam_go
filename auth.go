package steam_go

// Modified version from github.com/solovev/steam_go
// Credits: github.com/solovev, github.com/ramonberrutti, https://github.com/Fyb3roptik, https://github.com/anotherGoogleFan
import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	steamLogin      = "https://steamcommunity.com/openid/login"
	openNS          = "http://specs.openid.net/auth/2.0"
	openIdentifier  = "http://specs.openid.net/auth/2.0/identifier_select"
	nonceTimeLayout = "2006-01-02T15:04:05Z"
)

const (
	nonceLifetime       = 10 * time.Minute
	maxRememberedNonces = 65536
)

var acceptedNonces = &nonceStore{expires: make(map[string]time.Time)}

type nonceStore struct {
	mu          sync.Mutex
	expires     map[string]time.Time
	nextCleanup time.Time
}

func (s *nonceStore) accept(nonce string, now time.Time) bool {
	if !freshNonce(nonce, now) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !now.Before(s.nextCleanup) || len(s.expires) >= maxRememberedNonces {
		for key, expires := range s.expires {
			if now.After(expires) {
				delete(s.expires, key)
			}
		}
		s.nextCleanup = now.Add(time.Minute)
	}
	if _, exists := s.expires[nonce]; exists || len(s.expires) >= maxRememberedNonces {
		return false
	}
	issued, _ := time.Parse(nonceTimeLayout, nonce[:len(nonceTimeLayout)])
	s.expires[nonce] = issued.Add(nonceLifetime)
	return true
}

var steamIdentity = regexp.MustCompile(`^https?://steamcommunity\.com/openid/id/([0-9]{15,25})$`)

type OpenID struct {
	callback url.URL
	query    url.Values
	data     url.Values
	ctx      context.Context
	err      error
}

// NewOpenID uses the request host. Enable proxy only behind a trusted proxy
// that overwrites the forwarded host and protocol headers.
func NewOpenID(r *http.Request, proxy bool) *OpenID {
	origin := url.URL{Scheme: "http", Host: r.Host}
	if r.TLS != nil {
		origin.Scheme = "https"
	}
	if proxy {
		switch proto := r.Header.Get("X-Forwarded-Proto"); proto {
		case "http", "https":
			origin.Scheme = proto
		}
		if host := r.Header.Get("X-Forwarded-Host"); host != "" {
			origin.Host = host
		}
	}
	return NewOpenIDWithOrigin(r, origin.String())
}

// NewOpenIDWithOrigin uses a configured public origin such as
// https://example.com and takes the callback path and query from r.
func NewOpenIDWithOrigin(r *http.Request, publicOrigin string) *OpenID {
	id := &OpenID{ctx: r.Context()}
	origin, err := url.Parse(publicOrigin)
	if err != nil || origin.Hostname() == "" || origin.User != nil ||
		(origin.Scheme != "http" && origin.Scheme != "https") ||
		(origin.Path != "" && origin.Path != "/") || origin.ForceQuery ||
		origin.RawQuery != "" || origin.Fragment != "" {
		id.err = errors.New("invalid public OpenID origin")
		return id
	}
	if port := origin.Port(); port != "" {
		if _, err := strconv.ParseUint(port, 10, 16); err != nil {
			id.err = errors.New("invalid public OpenID origin")
			return id
		}
	}
	id.callback = url.URL{Scheme: origin.Scheme, Host: origin.Host, Path: r.URL.Path, RawPath: r.URL.RawPath}
	id.query, id.err = url.ParseQuery(r.URL.RawQuery)
	if id.err != nil {
		return id
	}
	id.data = id.query
	switch r.Method {
	case http.MethodGet:
	case http.MethodPost:
		id.err = r.ParseForm()
		id.data = r.Form
	default:
		id.err = errors.New("unsupported OpenID request method")
	}
	return id
}

func (id OpenID) AuthUrl() string {
	if id.err != nil || id.callback.Host == "" {
		return ""
	}
	callback := id.callback
	query := make(url.Values)
	for key, values := range id.query {
		if !strings.HasPrefix(key, "openid.") {
			query[key] = values
		}
	}
	callback.RawQuery = query.Encode()
	data := url.Values{
		"openid.claimed_id": {openIdentifier},
		"openid.identity":   {openIdentifier},
		"openid.mode":       {"checkid_setup"},
		"openid.ns":         {openNS},
		"openid.realm":      {(&url.URL{Scheme: callback.Scheme, Host: callback.Host}).String()},
		"openid.return_to":  {callback.String()},
	}
	return steamLogin + "?" + data.Encode()
}

func (id *OpenID) ValidateAndGetID() (string, error) {
	if id.err != nil {
		return "", id.err
	}
	for key, values := range id.data {
		if strings.HasPrefix(key, "openid.") && len(values) != 1 {
			return "", errors.New("duplicate OpenID parameter")
		}
	}
	if id.Mode() != "id_res" || id.data.Get("openid.ns") != openNS ||
		id.data.Get("openid.op_endpoint") != steamLogin || id.data.Get("openid.sig") == "" {
		return "", errors.New("invalid Steam OpenID assertion")
	}
	if !id.matchesReturnURL(id.data.Get("openid.return_to")) {
		return "", errors.New("OpenID return URL does not match the callback")
	}
	claimedID := id.data.Get("openid.claimed_id")
	identity := steamIdentity.FindStringSubmatch(claimedID)
	if identity == nil || claimedID != id.data.Get("openid.identity") {
		return "", errors.New("invalid Steam identity")
	}
	nonce := id.data.Get("openid.response_nonce")
	if !freshNonce(nonce, time.Now()) {
		return "", errors.New("invalid or expired OpenID nonce")
	}
	signed := make(map[string]bool)
	params := make(url.Values)
	for key, values := range id.data {
		if strings.HasPrefix(key, "openid.") {
			params[key] = values
		}
	}
	for _, field := range strings.Split(params.Get("openid.signed"), ",") {
		if signed[field] || params.Get("openid."+field) == "" {
			return "", errors.New("invalid OpenID signed field list")
		}
		signed[field] = true
	}
	for _, field := range []string{"op_endpoint", "return_to", "response_nonce", "assoc_handle", "claimed_id", "identity"} {
		if !signed[field] {
			return "", errors.New("required OpenID field is unsigned")
		}
	}
	params.Set("openid.mode", "check_authentication")
	req, err := http.NewRequestWithContext(id.ctx, http.MethodPost, steamLogin, strings.NewReader(params.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	body, err := readSteamResponse(req)
	if err != nil {
		return "", err
	}
	if !validVerificationResponse(string(body)) {
		return "", errors.New("verification of OpenID assertion rejected by Steam")
	}
	if !acceptedNonces.accept(nonce, time.Now()) {
		return "", errors.New("could not accept Steam OpenID nonce")
	}
	return identity[1], nil
}

func (id OpenID) matchesReturnURL(raw string) bool {
	callback, err := url.Parse(raw)
	if err != nil || callback.Scheme != id.callback.Scheme || callback.Host != id.callback.Host ||
		callback.EscapedPath() != id.callback.EscapedPath() || callback.User != nil ||
		callback.Fragment != "" || callback.Opaque != "" {
		return false
	}
	query, err := url.ParseQuery(callback.RawQuery)
	if err != nil {
		return false
	}
	for key, expected := range query {
		actual := id.query[key]
		if len(actual) != len(expected) {
			return false
		}
		for i, value := range expected {
			if actual[i] != value {
				return false
			}
		}
	}
	return true
}

func freshNonce(nonce string, now time.Time) bool {
	if len(nonce) < len(nonceTimeLayout) || len(nonce) > 255 {
		return false
	}
	stamp, err := time.Parse(nonceTimeLayout, nonce[:len(nonceTimeLayout)])
	if err != nil || stamp.Before(now.Add(-nonceLifetime)) || stamp.After(now.Add(time.Minute)) {
		return false
	}
	for _, ch := range nonce[len(nonceTimeLayout):] {
		if ch < 33 || ch > 126 {
			return false
		}
	}
	return true
}

func validVerificationResponse(body string) bool {
	fields := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSuffix(body, "\n"), "\n") {
		key, value, ok := strings.Cut(strings.TrimSuffix(line, "\r"), ":")
		if _, duplicate := fields[key]; !ok || key == "" || duplicate {
			return false
		}
		fields[key] = value
	}
	return fields["ns"] == openNS && fields["is_valid"] == "true"
}

func (id OpenID) Mode() string {
	return id.data.Get("openid.mode")
}
