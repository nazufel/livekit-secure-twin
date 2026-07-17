"""Minimal LiveKit agent for the demo.

Intentionally trivial — this project is about the token/auth layer, not the
agent. It connects to a room with a LEAST-PRIVILEGE token (subscribe only, no
publish, short TTL — the same discipline the hardened token server applies to
human listeners), logs participants, and consumes any audio it receives. It
needs no AI-provider keys and runs entirely against the local livekit-server.

    python -m agent
"""

import asyncio
import logging
import os
import signal
from datetime import timedelta

from livekit import api, rtc

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("agent")

URL = os.environ.get("LIVEKIT_URL", "ws://localhost:7880")
API_KEY = os.environ.get("LIVEKIT_API_KEY", "devkey")
API_SECRET = os.environ.get("LIVEKIT_API_SECRET", "secret")
ROOM = os.environ.get("AGENT_ROOM", "demo-room")
IDENTITY = os.environ.get("AGENT_IDENTITY", "echo-agent")


def build_token() -> str:
    """Mint a least-privilege token: subscribe only, no publish, no admin, short TTL."""
    grant = api.VideoGrants(
        room_join=True,
        room=ROOM,
        can_subscribe=True,
        can_publish=False,
        can_publish_data=False,
    )
    return (
        api.AccessToken(API_KEY, API_SECRET)
        .with_identity(IDENTITY)
        .with_name("Echo Agent")
        .with_grants(grant)
        .with_ttl(timedelta(minutes=15))
        .to_jwt()
    )


async def consume(track: rtc.Track, identity: str) -> None:
    """Read audio frames from a subscribed track (the echo stub)."""
    frames = 0
    async for _ in rtc.AudioStream(track):
        frames += 1
        if frames % 100 == 0:
            log.info("received %d audio frames from %s", frames, identity)


async def main() -> None:
    loop = asyncio.get_running_loop()
    room = rtc.Room(loop=loop)

    @room.on("participant_connected")
    def _on_join(p: rtc.RemoteParticipant) -> None:
        log.info("participant joined: %s", p.identity)

    @room.on("track_subscribed")
    def _on_track(track: rtc.Track, _pub, participant: rtc.RemoteParticipant) -> None:
        if track.kind == rtc.TrackKind.KIND_AUDIO:
            log.info("subscribed to audio from %s", participant.identity)
            asyncio.create_task(consume(track, participant.identity))

    await room.connect(URL, build_token())
    log.info("connected to room %s as %s", ROOM, IDENTITY)

    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    await room.disconnect()


if __name__ == "__main__":
    asyncio.run(main())
