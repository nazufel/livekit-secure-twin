package main

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/livekit/protocol/auth"
)

type tokenRequest struct {
	Room     string `json:"room"`
	Identity string `json:"identity"`
}

// handleToken is V2, V3, V4, and V6.
//
//	V2: room and identity come straight from the request body with no auth,
//	    so a caller can join ANY room as ANYONE.
//	V3: every token gets RoomAdmin plus wildcard publish (no source restriction).
//	V4: the token is valid for 30 days — a leaked token is a near-permanent key.
//	V6: every token carries a full SIP grant (outbound calling / toll fraud).
func (c config) handleToken(w http.ResponseWriter, r *http.Request) {
	var req tokenRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	at := auth.NewAccessToken(c.apiKey, c.apiSecret)
	at.SetIdentity(req.Identity). // V2: identity is attacker-controlled
					SetVideoGrant(&auth.VideoGrant{
			RoomJoin:   true,
			Room:       req.Room,      // V2: room is attacker-controlled
			RoomAdmin:  true,          // V3: every participant can moderate/kick
			CanPublish: boolPtr(true), // V3: wildcard publish, no CanPublishSources
		}).
		SetSIPGrant(&auth.SIPGrant{ // V6: outbound calling for everyone
			Admin: true,
			Call:  true,
		}).
		SetValidFor(30 * 24 * time.Hour) // V4: 30-day expiry

	token, err := at.ToJWT()
	if err != nil {
		http.Error(w, "could not create token", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "url": c.livekitURL})
}

func boolPtr(b bool) *bool { return &b }
