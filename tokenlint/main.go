// Command tokenlint decodes a LiveKit access token and flags dangerous grants.
//
// It parses the JWT WITHOUT verifying the signature — it inspects claims, it does
// not authenticate. Exit codes: 0 clean, 1 findings present, 2 malformed token.
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"
)

// claims is the subset of a LiveKit token we inspect.
type claims struct {
	Iss      string      `json:"iss"`
	Sub      string      `json:"sub"`
	Exp      int64       `json:"exp"`
	Nbf      int64       `json:"nbf"`
	Iat      int64       `json:"iat"`
	Identity string      `json:"identity"`
	Metadata string      `json:"metadata"`
	Video    *videoGrant `json:"video"`
	SIP      *sipGrant   `json:"sip"`
}

type videoGrant struct {
	RoomCreate        bool     `json:"roomCreate"`
	RoomList          bool     `json:"roomList"`
	RoomRecord        bool     `json:"roomRecord"`
	RoomAdmin         bool     `json:"roomAdmin"`
	RoomJoin          bool     `json:"roomJoin"`
	Room              string   `json:"room"`
	CanPublish        *bool    `json:"canPublish"`
	CanSubscribe      *bool    `json:"canSubscribe"`
	CanPublishData    *bool    `json:"canPublishData"`
	CanPublishSources []string `json:"canPublishSources"`
	IngressAdmin      bool     `json:"ingressAdmin"`
}

type sipGrant struct {
	Admin bool `json:"admin"`
	Call  bool `json:"call"`
}

type finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

type report struct {
	Identity string    `json:"identity"`
	Room     string    `json:"room"`
	TTL      string    `json:"ttl"`
	Findings []finding `json:"findings"`
}

func main() {
	var (
		file   = flag.String("file", "", "read the token from this file instead of an argument")
		asJSON = flag.Bool("json", false, "emit machine-readable JSON")
		admin  = flag.Bool("admin", false, "treat the token as an intended admin token (suppresses admin-grant findings)")
		maxTTL = flag.Duration("max-ttl", time.Hour, "maximum allowed token lifetime")
	)
	flag.Parse()

	raw, err := readToken(*file, flag.Args())
	if err != nil {
		fmt.Fprintln(os.Stderr, "tokenlint:", err)
		os.Exit(2)
	}

	c, err := decode(raw)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tokenlint: malformed token:", err)
		os.Exit(2)
	}

	findings := lint(c, *maxTTL, *admin)
	rep := report{
		Identity: firstNonEmpty(c.Identity, c.Sub),
		Room:     roomOf(c),
		TTL:      ttlOf(c).String(),
		Findings: findings,
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		printText(rep)
	}

	if len(findings) > 0 {
		os.Exit(1)
	}
}

func readToken(file string, args []string) (string, error) {
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	if len(args) != 1 {
		return "", fmt.Errorf("usage: tokenlint [--file token.txt] [--json] [--max-ttl 1h] <jwt>")
	}
	return strings.TrimSpace(args[0]), nil
}

// decode parses the JWT payload without verifying the signature.
func decode(token string) (*claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("expected 3 dot-separated segments, got %d", len(parts))
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("decode payload: %w", err)
	}
	var c claims
	if err := json.Unmarshal(payload, &c); err != nil {
		return nil, fmt.Errorf("parse claims: %w", err)
	}
	return &c, nil
}

// lint runs every check and returns the findings. It has no IO so it is easy to
// test. The checks map one-to-one to the vulnerabilities in FINDINGS.md.
func lint(c *claims, maxTTL time.Duration, adminExpected bool) []finding {
	var out []finding
	add := func(code, sev, msg string) { out = append(out, finding{code, sev, msg}) }

	isAdmin := adminExpected || looksAdmin(c)
	v := c.Video

	// Over-privileged admin grants on a token that isn't meant to be admin.
	if v != nil {
		if v.RoomAdmin && !isAdmin {
			add("ROOM_ADMIN", "high", "roomAdmin granted on a non-admin token (can moderate/kick)")
		}
		if v.RoomCreate && !isAdmin {
			add("ROOM_CREATE", "high", "roomCreate granted on a non-admin token")
		}
		if v.IngressAdmin && !isAdmin {
			add("INGRESS_ADMIN", "high", "ingressAdmin granted on a non-admin token")
		}
		if v.RoomRecord && !isAdmin {
			add("ROOM_RECORD", "medium", "roomRecord (egress) granted on a non-admin token")
		}

		// Wildcard publish: publishing allowed with no source restriction.
		if len(v.CanPublishSources) == 0 {
			switch {
			case v.CanPublish != nil && *v.CanPublish:
				add("WILDCARD_PUBLISH", "medium", "canPublish is true with no canPublishSources (may publish camera/screen, not just mic)")
			case v.CanPublish == nil && v.RoomJoin:
				add("IMPLICIT_PUBLISH", "medium", "publish permissions unset — LiveKit grants ALL publish/subscribe by default; set them explicitly")
			}
		}

		// A join/admin grant with no room scopes the token to every room.
		if v.Room == "" && (v.RoomJoin || v.RoomAdmin) {
			add("MISSING_ROOM", "low", "roomJoin/roomAdmin set but room is empty — token is not scoped to a room")
		}
	}

	// Any SIP grant on a normal participant is an outbound-calling / toll-fraud risk.
	if c.SIP != nil && (c.SIP.Admin || c.SIP.Call) {
		add("SIP_GRANT", "high", "SIP grant present — participant can place outbound calls")
	}

	// Expiry.
	switch {
	case c.Exp == 0:
		add("NO_EXPIRY", "high", "token has no exp — a leaked token never expires")
	default:
		if ttl := ttlOf(c); ttl > maxTTL {
			add("LONG_EXPIRY", "medium", fmt.Sprintf("token lifetime %s exceeds max %s", ttl, maxTTL))
		}
	}

	return out
}

// looksAdmin is a heuristic: a token is treated as an intended admin token if its
// identity or metadata mentions "admin". Keeps admin fixtures from self-flagging.
func looksAdmin(c *claims) bool {
	return strings.Contains(strings.ToLower(c.Identity+" "+c.Sub+" "+c.Metadata), "admin")
}

func ttlOf(c *claims) time.Duration {
	if c.Exp == 0 {
		return 0
	}
	base := c.Nbf
	if base == 0 {
		base = c.Iat
	}
	if base == 0 {
		return 0
	}
	return time.Duration(c.Exp-base) * time.Second
}

func roomOf(c *claims) string {
	if c.Video != nil {
		return c.Video.Room
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func printText(r report) {
	fmt.Printf("identity: %s\n", r.Identity)
	fmt.Printf("room:     %s\n", orDash(r.Room))
	fmt.Printf("ttl:      %s\n", r.TTL)
	if len(r.Findings) == 0 {
		fmt.Println("\nno findings — token looks least-privilege")
		return
	}
	fmt.Printf("\n%d finding(s):\n", len(r.Findings))
	for _, f := range r.Findings {
		fmt.Printf("  [%s] %s: %s\n", strings.ToUpper(f.Severity), f.Code, f.Message)
	}
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
