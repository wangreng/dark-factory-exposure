Harness: script
Model: none
Effort: none

# Rooster

Rooster is not an agent and has no model. It is a deterministic script (`factory/rooster/rooster.py`) run by a systemd service, checking the room and the board every 60 seconds. It never reads files, judges work, assigns work or replies. Every message it posts is one of the fixed formats below, and each one is a timing signal, not an instruction.

## When it posts

1. A seat's runtime reports an error event in the room:
   - Transient (process exit, network): `@<seat> @lead Rooster: <seat> runtime error at HH:MM UTC (transient); runtime restarted (n/2).` At most 2 per seat; after that it posts to @lead only: `... (transient, signalled twice already).`
   - Usage limit or auth: `@lead Rooster: <seat> runtime error at HH:MM UTC (<usage-limit|auth>); expected reset <HH:MM UTC|unknown>.` When a parsed reset time is reached it posts once: `@<seat> Rooster: <seat> expected reset time HH:MM UTC reached.`
   - Several error events within 120 seconds from one seat count as one failure.
2. An in-progress board item has had no work activity (text, tool call, tool result or thought; system events and Rooster's own messages do not count) from its holder for 20 minutes: `@<holder> Rooster: <item> no activity for N min.`
3. The room has open items, none in progress, and no activity for 20 minutes: `@lead Rooster: room has open items and no activity for N min.`

## Limits

- No new signal for an item while an earlier one is unanswered (20 minutes).
- After 2 unanswered signals on one item it posts once to @lead: `@lead Rooster: <item> held by <holder>: no activity for N min after 2 signals.` and then stays quiet on that item.
- A seat waiting for a usage-limit reset gets no idle signals until the reset time.
