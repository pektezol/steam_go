package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/pektezol/steam_go"
)

const (
	publicOrigin = "http://localhost:8081"
	stateCookie  = "steam_login_state"
)

func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")

	login := steam_go.NewOpenIDWithOrigin(r, publicOrigin)
	switch login.Mode() {
	case "":
		startLogin(w, r)
	case "cancel":
		w.Write([]byte("Authorization cancelled"))
	case "id_res":
		if !matchesLoginState(r) {
			http.Error(w, "Invalid login state", http.StatusBadRequest)
			return
		}
		steamID, err := login.ValidateAndGetID()
		if err != nil {
			http.Error(w, "Steam authentication failed", http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, loginCookie("", -1))
		w.Write([]byte(steamID))
	default:
		http.Error(w, "Invalid Steam login response", http.StatusBadRequest)
	}
}

func startLogin(w http.ResponseWriter, r *http.Request) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		http.Error(w, "Invalid login query", http.StatusBadRequest)
		return
	}
	var token [32]byte
	if _, err := rand.Read(token[:]); err != nil {
		http.Error(w, "Could not start Steam login", http.StatusInternalServerError)
		return
	}
	state := hex.EncodeToString(token[:])
	// Include the same state in the browser cookie and the URL Steam signs.
	query.Set("state", state)
	r.URL.RawQuery = query.Encode()
	login := steam_go.NewOpenIDWithOrigin(r, publicOrigin)
	http.SetCookie(w, loginCookie(state, 600))
	http.Redirect(w, r, login.AuthUrl(), http.StatusFound)
}

func matchesLoginState(r *http.Request) bool {
	cookie, err := r.Cookie(stateCookie)
	if err != nil || len(cookie.Value) != 64 {
		return false
	}
	callback, err := url.Parse(r.URL.Query().Get("openid.return_to"))
	// ValidateAndGetID checks that this signed URL matches the current request.
	return err == nil && subtle.ConstantTimeCompare([]byte(callback.Query().Get("state")), []byte(cookie.Value)) == 1
}

func loginCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: stateCookie, Value: value, Path: "/login", MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteLaxMode,
	}
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", loginHandler)
	server := &http.Server{
		Addr: "localhost:8081", Handler: mux,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second,
	}
	log.Fatal(server.ListenAndServe())
}
