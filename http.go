package steam_go

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

const maxSteamResponse = 1 << 20

var steamHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func readSteamResponse(req *http.Request) ([]byte, error) {
	resp, err := steamHTTPClient.Do(req)
	if err != nil {
		// The URL in a client error may contain the API key.
		return nil, errors.New("request to Steam failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP status %d from Steam", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSteamResponse+1))
	if err != nil {
		return nil, errors.New("could not read Steam response")
	}
	if len(body) > maxSteamResponse {
		return nil, errors.New("response from Steam exceeds size limit")
	}
	return body, nil
}
