package main

// role controls which least-privilege grant a session receives.
type role string

const (
	roleListener role = "listener"
	roleCaller   role = "caller"
)

// principal is who a request is authenticated as. It is derived entirely on the
// server from the bearer token — never from the request body.
type principal struct {
	identity string
	role     role
	room     string
}

// demoSessions stands in for a real auth provider. In production this would be a
// session store or IdP; a static map keeps the demo self-contained while still
// proving the pattern: the client proves who it is, and the server — not the
// request body — decides identity, role, and room.
//
// These bearer values are demo credentials, documented in hardened/README.md.
var demoSessions = map[string]principal{
	"demo-alice-caller": {identity: "alice", role: roleCaller, room: "demo-room"},
	"demo-bob-listener": {identity: "bob", role: roleListener, room: "demo-room"},
}

func lookupSession(bearer string) (principal, bool) {
	p, ok := demoSessions[bearer]
	return p, ok
}
