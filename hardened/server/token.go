package main

import (
	"net/http"
	"strings"
	"time"

	"github.com/livekit/protocol/auth"
)

// handleToken is the hardened counterpart to the vulnerable /token endpoint.
//
//	Fixes V2: the endpoint requires a session. identity and room come from the
//	          authenticated principal, never from the request body.
//	Fixes V3: grants are least-privilege and role-scoped (listener vs caller).
//	Fixes V4: tokens are valid for 15 minutes; LiveKit refreshes live clients.
//	Fixes V6: no SIP grant is ever attached.
func (c config) handleToken(w http.ResponseWriter, r *http.Request) {
	p, ok := authenticate(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}

	at := auth.NewAccessToken(c.apiKey, c.apiSecret)
	at.SetIdentity(p.identity). // from the session, not the body
					SetVideoGrant(grantForRole(p)). // least privilege
					SetValidFor(15 * time.Minute)    // short TTL, LiveKit auto-refreshes

	token, err := at.ToJWT()
	if err != nil {
		http.Error(w, "could not create token", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token, "url": c.livekitURL})
}

// authenticate resolves the bearer token to a principal. No bearer, no token.
func authenticate(r *http.Request) (principal, bool) {
	bearer := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if bearer == "" {
		return principal{}, false
	}
	return lookupSession(bearer)
}

// grantForRole returns the minimal grant for the principal's role.
//
// LiveKit treats an *unset* CanPublish/CanSubscribe as "all permissions granted,"
// so a listener must set CanPublish/CanPublishData to false explicitly — omitting
// them would silently allow publishing.
func grantForRole(p principal) *auth.VideoGrant {
	switch p.role {
	case roleCaller:
		return &auth.VideoGrant{
			RoomJoin:          true,
			Room:              p.room,
			CanSubscribe:      boolPtr(true),
			CanPublish:        boolPtr(true),
			CanPublishSources: []string{"microphone"}, // audio only — no camera/screen
		}
	default: // listener
		return &auth.VideoGrant{
			RoomJoin:       true,
			Room:           p.room,
			CanSubscribe:   boolPtr(true),
			CanPublish:     boolPtr(false),
			CanPublishData: boolPtr(false),
		}
	}
}

func boolPtr(b bool) *bool { return &b }
