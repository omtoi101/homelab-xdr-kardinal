# Lab changes: approvals for what you changed yourself

**Why.** Moving the desktop look's source on Backups made its approval disappear, for two reasons, and what was left sat below
every security finding on *Needs you*.

1. Backups compared a host's schedule and options but not its role, so it showed "scheduled" while a new role waited.
2. The same switch always makes the same action id. Going from A to B and back to A met a record that was already executed and
   verified, so nobody was asked and the host kept its old role.

**What.** A *Lab changes* page for requests a person caused in the console, *Needs you* for what a finding asks for, a count on
each. Backups links to the card and never says "waiting for you" about something that is not. A switch that is needed again
is asked again. A rejected, failed or undone one is asked again only after it was taken back in between: a no stays a no.

**Not.** No new approve route, no change to the gate, the password or the agents.

## Approaches

| | For | Against |
|---|---|---|
| **A page of its own, by cause (`lane`)**: chosen | separate as asked; a new kind of lab change only needs its key | one more page |
| A filter in *Needs you* | least work | the two still share a page and a count |
| Approve inline on Backups | fewest clicks | mixes setting with deciding; every later kind needs its own |

Sorted by cause, not by severity or verb: a `config.change` can also be a security fix.

**Left out.** By reading the code, a security finding that returns after its fix was verified may have the same "never asked
again" gap. Not tested, not changed here.
