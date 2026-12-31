"""lab-admin: the lab's admin panel. Configuration, fine-grained control and monitoring for every service of the
deploy/ compose stack, behind a mandatory token.

What it may do, and nothing more:
  - edit the *override* settings of labxdr and the dashboard (an allowlist of operational keys, validated, versioned,
    every change in a hash-chained audit log); never the approval gate, endpoints, binds or secrets;
  - start / stop / restart the stack's own containers, through a Docker socket proxy that allows only those three
    calls plus listing, stats, logs and events (svc/admin/deploy/haproxy.cfg);
  - queue an XDR analysis cycle or a host audit through labxdr's narrow ops route.
It never approves an XDR action, never runs a command, never shows a secret.
"""
__version__ = "1.0"
