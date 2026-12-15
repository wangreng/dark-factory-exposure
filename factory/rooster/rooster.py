#!/usr/bin/env python3
"""Rooster: a non-LLM timing signal for a Band room.

It reads the room and the board, and posts fixed-format signals only:
  - a seat's runtime reported an error (with a reason class and, for usage limits, the reset time)
  - an in-progress item has had no real work events for N minutes
It never gives instructions, never judges work, and never posts free text.

Usage: rooster.py <room-id> [--once] [--dry-run] [--state FILE]
Env:   ROOSTER_OWNER (default wangreng), ROOSTER_STALL_MIN (20), ROOSTER_TICK_S (60)
"""
import json, os, re, subprocess, sys, time, datetime as dt

OWNER = os.environ.get("ROOSTER_OWNER", "wangreng")
STALL_MIN = int(os.environ.get("ROOSTER_STALL_MIN", "20"))
TICK = int(os.environ.get("ROOSTER_TICK_S", "60"))
ME = f"{OWNER}/rooster"
REAL = {"text", "tool_call", "tool_result", "thought"}          # system [task] events do not count
QUOTA = re.compile(r"usage limit|rate limit|quota|too many requests|\b429\b", re.I)
AUTH = re.compile(r"\b401\b|\b403\b|unauthori[sz]ed|auth(entication)? (failed|error)|log ?in required|expired token", re.I)
RESET = re.compile(r"try again (?:at|in) ([0-9]{1,2}:[0-9]{2}\s*[AP]M|[0-9]+\s*(?:minutes?|hours?))", re.I)

def band(*a):
    r = subprocess.run(["band", *a], capture_output=True, text=True)
    return r.stdout

def now():
    return dt.datetime.now(dt.timezone.utc)

def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))

def hhmm(t):
    return t.strftime("%H:%M UTC")

def messages(room):
    d = json.loads(band("room", "messages", room, "--json") or "{}")
    return sorted(d.get("messages", []), key=lambda m: m["inserted_at"])

def board(room):
    items, cur = {}, None
    for line in band("work", "board", room, "--as", ME).splitlines():
        m = re.match(r"^(#\d+) \[(\w+)\]", line)
        if m:
            cur = m.group(1); items[cur] = {"status": m.group(2), "holders": []}
            continue
        m = re.match(r"^\s+(\S+/\S+) (InProgress|Blocked)", line)
        if m and cur:
            items[cur]["holders"].append(m.group(1))
    return items

def participants(room):
    out = {}
    for line in band("room", "participants", room).splitlines():
        m = re.match(r"^(\S+/(\S+)) .*id=([0-9a-f-]+)", line)
        if m: out[m.group(3)] = m.group(2).capitalize()
    return out

def handle(name):
    return f"{OWNER}/{name.lower()}"

def classify(text):
    if QUOTA.search(text): return "usage-limit"
    if AUTH.search(text): return "auth"
    return "transient"

def reset_at(text, seen):
    m = RESET.search(text)
    if not m: return None
    v = m.group(1).strip()
    if re.search(r"[AP]M", v, re.I):
        t = dt.datetime.strptime(v.upper().replace(" ", ""), "%I:%M%p").time()
        r = seen.replace(hour=t.hour, minute=t.minute, second=0, microsecond=0)   # runtime clock is UTC on this machine
        return r if r > seen else r + dt.timedelta(days=1)
    n = int(re.match(r"\d+", v).group())
    return seen + (dt.timedelta(hours=n) if "hour" in v else dt.timedelta(minutes=n))

class Rooster:
    def __init__(self, room, state, dry):
        self.room, self.path, self.dry = room, state, dry
        self.s = {"seen": [], "nudges": {}, "restarts": {}, "pending_reset": {}}
        if os.path.exists(state):
            self.s.update(json.load(open(state)))

    def save(self):
        json.dump(self.s, open(self.path, "w"), indent=1)

    def post(self, mentions, body):
        text = " ".join("@" + m for m in mentions) + " Rooster: " + body
        print(now().isoformat(timespec="seconds"), "POST", text, flush=True)
        if self.dry: return
        p = os.path.join(os.path.dirname(os.path.abspath(self.path)), "msg.md")
        with open(p, "w") as f: f.write(text + "\n")
        os.chmod(p, 0o600)
        band("send", "--as", ME, self.room, "--body-file", p)

    def tick(self, msgs, items, t):
        lead = handle("lead")
        names = dict(getattr(self, "ids", {}))
        names.update({m["sender_id"]: m["sender_name"] for m in msgs if m.get("sender_name") not in (None, "", "Unknown")})
        for m in msgs:
            if m.get("sender_name") in (None, "", "Unknown"): m["sender_name"] = names.get(m.get("sender_id"), "unknown")
        last_real = {}
        for m in msgs:
            if m["sender_name"] == "Rooster": continue
            if m["message_type"] in REAL:
                last_real[handle(m["sender_name"])] = ts(m["inserted_at"])
        # 1) runtime errors are events
        for m in msgs:
            if m["message_type"] != "error" or m["id"] in self.s["seen"]: continue
            self.s["seen"].append(m["id"])
            seat, when = handle(m["sender_name"]), ts(m["inserted_at"])
            if last_real.get(seat) and last_real[seat] > when: continue        # already recovered
            prev = self.s.setdefault("last_error", {}).get(seat)
            if prev and abs((when - ts(prev)).total_seconds()) < 120: continue   # same failure, several error events
            self.s["last_error"][seat] = when.isoformat()
            kind = classify(json.dumps(m.get("content")))
            if kind == "transient":
                n = self.s["restarts"].get(seat, 0)
                if n >= 2:
                    self.post([lead], f"{seat} runtime error at {hhmm(when)} (transient, signalled twice already).")
                    continue
                self.s["restarts"][seat] = n + 1
                band("restart", "--as", seat) if not self.dry else None
                self.post([seat, lead], f"{seat} runtime error at {hhmm(when)} (transient); runtime restarted ({n+1}/2).")
            else:
                r = reset_at(json.dumps(m.get("content")), when)
                eta = hhmm(r) if r else "unknown"
                if r: self.s["pending_reset"][seat] = r.isoformat()
                self.post([lead], f"{seat} runtime error at {hhmm(when)} ({kind}); expected reset {eta}.")
        # 1b) usage-limit reset reached: one signal to the seat
        for seat, r in list(self.s["pending_reset"].items()):
            if t >= ts(r):
                del self.s["pending_reset"][seat]
                self.post([seat], f"{seat} expected reset time {hhmm(ts(r))} reached.")
        # 2) stalled in-progress items
        for uid, it in items.items():
            if it["status"] not in ("InProgress",): continue
            for h in it["holders"] or [lead]:
                if h in self.s["pending_reset"]: continue
                last = last_real.get(h)
                key = f"{uid}|{h}"
                nd = self.s["nudges"].get(key)
                if nd and last and last > ts(nd["at"]):
                    del self.s["nudges"][key]; nd = None                     # responded
                idle = (t - last).total_seconds() / 60 if last else None
                if idle is None or idle < STALL_MIN: continue
                if nd and (t - ts(nd["at"])).total_seconds() / 60 < STALL_MIN: continue   # unanswered signal outstanding
                count = (nd or {}).get("count", 0)
                if count >= 2:
                    if not nd.get("escalated"):
                        nd["escalated"] = True
                        self.post([lead], f"{uid} held by {h}: no activity for {int(idle)} min after 2 signals.")
                    continue
                self.s["nudges"][key] = {"at": t.isoformat(), "count": count + 1}
                self.post([h], f"{uid} no activity for {int(idle)} min.")
        # 3) whole room idle with nothing in progress
        if not any(i["status"] == "InProgress" for i in items.values()) and any(i["status"] == "Pending" for i in items.values()):
            last = max(last_real.values()) if last_real else None
            nd = self.s["nudges"].get("room")
            if nd and last and last > ts(nd["at"]): del self.s["nudges"]["room"]; nd = None
            if last and (t - last).total_seconds() / 60 >= STALL_MIN and not nd:
                self.s["nudges"]["room"] = {"at": t.isoformat(), "count": 1}
                self.post([lead], f"room has open items and no activity for {int((t - last).total_seconds() / 60)} min.")
        self.s["seen"] = self.s["seen"][-500:]
        self.save()

def main():
    a = sys.argv[1:]
    room = a[0]; dry = "--dry-run" in a; once = "--once" in a
    state = a[a.index("--state") + 1] if "--state" in a else os.path.expanduser(f"~/.rooster-{room[:8]}.json")
    r = Rooster(room, state, dry)
    while True:
        try:
            r.ids = participants(room)
            r.tick(messages(room), board(room), now())
        except Exception as e:
            print("tick failed:", e, file=sys.stderr, flush=True)
        if once: return
        time.sleep(TICK)

if __name__ == "__main__":
    main()
