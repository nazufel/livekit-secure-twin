// Command gen writes the tokenlint fixture tokens to tokenlint/fixtures/.
//
// The signing secret below is FAKE — a throwaway used only to produce sample
// tokens for the linter's tests. It is not, and must never be, a real secret.
// Run with: go run ./tokenlint/gen
package main

import (
	"log"
	"os"
	"path/filepath"
	"time"

	jwtv5 "github.com/golang-jwt/jwt/v5"
	"github.com/livekit/protocol/auth"
)

// Fake, public credentials. Not real secrets — see tokenlint/fixtures/README.md.
const (
	fakeKey    = "APIfixturekey"
	fakeSecret = "fixture-secret-not-real-do-not-use"
)

const outDir = "tokenlint/fixtures"

func main() {
	write("clean.jwt", mint("user-alice", 15*time.Minute, &auth.VideoGrant{
		RoomJoin:          true,
		Room:              "demo-room",
		CanSubscribe:      ptr(true),
		CanPublish:        ptr(true),
		CanPublishSources: []string{"microphone"},
	}, nil))

	write("over-broad.jwt", mint("user-123", 15*time.Minute, &auth.VideoGrant{
		RoomJoin:     true,
		Room:         "demo-room",
		RoomAdmin:    true,
		RoomCreate:   true,
		IngressAdmin: true,
		CanPublish:   ptr(true), // wildcard: no CanPublishSources
	}, nil))

	write("wildcard-publish.jwt", mint("user-456", 15*time.Minute, &auth.VideoGrant{
		RoomJoin:   true,
		Room:       "demo-room",
		CanPublish: ptr(true), // no CanPublishSources restriction
	}, nil))

	write("sip.jwt", mint("user-789", 15*time.Minute, &auth.VideoGrant{
		RoomJoin:          true,
		Room:              "demo-room",
		CanSubscribe:      ptr(true),
		CanPublish:        ptr(true),
		CanPublishSources: []string{"microphone"},
	}, &auth.SIPGrant{Admin: true, Call: true}))

	write("long-expiry.jwt", mint("user-321", 30*24*time.Hour, &auth.VideoGrant{
		RoomJoin:          true,
		Room:              "demo-room",
		CanSubscribe:      ptr(true),
		CanPublish:        ptr(true),
		CanPublishSources: []string{"microphone"},
	}, nil))

	write("missing-room.jwt", mint("user-654", 15*time.Minute, &auth.VideoGrant{
		RoomJoin:     true, // no Room — token is not scoped to a room
		CanSubscribe: ptr(true),
		CanPublish:   ptr(false),
	}, nil))

	// The SDK always stamps an exp, so a genuine no-expiry token is hand-signed.
	write("no-expiry.jwt", mintNoExpiry("user-777"))

	log.Printf("wrote fixtures to %s/", outDir)
}

func mint(identity string, ttl time.Duration, v *auth.VideoGrant, s *auth.SIPGrant) string {
	at := auth.NewAccessToken(fakeKey, fakeSecret).
		SetIdentity(identity).
		SetVideoGrant(v).
		SetValidFor(ttl)
	if s != nil {
		at.SetSIPGrant(s)
	}
	token, err := at.ToJWT()
	if err != nil {
		log.Fatalf("mint %s: %v", identity, err)
	}
	return token
}

// mintNoExpiry hand-signs a token with no exp claim to exercise the NO_EXPIRY
// check (the LiveKit SDK cannot produce one).
func mintNoExpiry(identity string) string {
	now := time.Now()
	tok := jwtv5.NewWithClaims(jwtv5.SigningMethodHS256, jwtv5.MapClaims{
		"iss":      fakeKey,
		"sub":      identity,
		"identity": identity,
		"nbf":      now.Unix(),
		"iat":      now.Unix(),
		// deliberately no "exp"
		"video": map[string]any{
			"roomJoin":     true,
			"room":         "demo-room",
			"canSubscribe": true,
			"canPublish":   false,
		},
	})
	s, err := tok.SignedString([]byte(fakeSecret))
	if err != nil {
		log.Fatalf("mint no-expiry: %v", err)
	}
	return s
}

func write(name, token string) {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outDir, name), []byte(token+"\n"), 0o644); err != nil {
		log.Fatal(err)
	}
}

func ptr[T any](v T) *T { return &v }
