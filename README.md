# steam_go

Steam OpenID login and player summaries for Go.

## Installation

```sh
go get github.com/pektezol/steam_go
```

## Usage

Run `go run ./example` from the repository root, then open
[localhost:8081/login](http://localhost:8081/login). The [example handler](example/main.go)
shows how to start a login and bind the signed callback to the initiating browser
using a random state and a short-lived cookie.

Use `steam_go.NewOpenIDWithOrigin(r, "https://example.com")` with the configured
public origin of your application. Use HTTPS and a Secure cookie in production.
If you use `steam_go.NewOpenID(r, true)`, only accept requests from a trusted
proxy that overwrites `X-Forwarded-Host` and `X-Forwarded-Proto`.
With proxy mode disabled, restrict accepted request hosts at your server or proxy.
An invalid origin or request makes `AuthUrl()` return an empty string.

Callback verification checks nonce freshness and tracks accepted nonces within
each process. Steam's direct verification provides provider-side replay
protection across application instances under OpenID 2.0.

Use `steam_go.GetPlayerSummaries(steamID, apiKey)` for a player lookup. It
returns an error when Steam returns no matching players.
