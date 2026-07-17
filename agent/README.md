# agent

A deliberately trivial LiveKit agent. This project is about the token/auth layer,
not the agent, so this is the minimum that demonstrates a real participant joining
a room.

It connects with a **least-privilege token** (subscribe only, no publish, no
admin, 15-minute TTL — the same discipline the hardened server applies to human
listeners), logs participants, and consumes any audio it receives. It needs **no
AI-provider keys** and runs entirely against the local `livekit-server`.

## Run

```bash
make up            # local livekit-server
make install-agent # create .venv and install deps (first time)
make agent         # connect to demo-room as echo-agent
```

Config via env (defaults match the local dev server): `LIVEKIT_URL`,
`LIVEKIT_API_KEY`, `LIVEKIT_API_SECRET`, `AGENT_ROOM`, `AGENT_IDENTITY`.

> The token-minting path (`build_token`) is exercised by CI; the room/audio path
> requires a running `livekit-server` and a publishing participant to observe.
