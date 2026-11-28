package steam_go

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
)

type PlayerSummaries struct {
	SteamId                  string `json:"steamid"`
	CommunityVisibilityState int    `json:"communityvisibilitystate"`
	ProfileState             int    `json:"profilestate"`
	PersonaName              string `json:"personaname"`
	LastLogOff               int    `json:"lastlogoff"`
	ProfileUrl               string `json:"profileurl"`
	Avatar                   string `json:"avatar"`
	AvatarMedium             string `json:"avatarmedium"`
	AvatarFull               string `json:"avatarfull"`
	PersonaState             int    `json:"personastate"`

	CommentPermission int    `json:"commentpermission"`
	RealName          string `json:"realname"`
	PrimaryClanId     string `json:"primaryclanid"`
	TimeCreated       int    `json:"timecreated"`
	LocCountryCode    string `json:"loccountrycode"`
	LocStateCode      string `json:"locstatecode"`
	LocCityId         int    `json:"loccityid"`
	GameId            string `json:"gameid"`
	GameExtraInfo     string `json:"gameextrainfo"`
	GameServerIp      string `json:"gameserverip"`
}

func GetPlayerSummaries(steamId, apiKey string) (*PlayerSummaries, error) {
	query := url.Values{"key": {apiKey}, "steamids": {steamId}}
	req, err := http.NewRequest(http.MethodGet, "https://api.steampowered.com/ISteamUser/GetPlayerSummaries/v2/?"+query.Encode(), nil)
	if err != nil {
		return nil, errors.New("could not create Steam request")
	}
	body, err := readSteamResponse(req)
	if err != nil {
		return nil, err
	}
	type Result struct {
		Response struct {
			Players []PlayerSummaries `json:"players"`
		} `json:"response"`
	}
	var data Result
	if err := json.Unmarshal(body, &data); err != nil {
		return nil, errors.New("invalid Steam player response")
	}
	if len(data.Response.Players) == 0 {
		return nil, errors.New("no players returned by Steam")
	}
	return &data.Response.Players[0], nil
}
