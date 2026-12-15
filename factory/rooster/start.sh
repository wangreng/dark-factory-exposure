#!/bin/sh
# Bind Rooster's Band identity to this long-lived process, then run the loop.
band attach --as wangreng/rooster --host generic --host-pid $$ --room "$ROOSTER_ROOM" >/dev/null
exec python3 /data/home/band-work/factory/rooster/rooster.py "$ROOSTER_ROOM"
