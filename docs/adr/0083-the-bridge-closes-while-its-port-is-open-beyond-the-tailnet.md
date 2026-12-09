---
status: proposed
---

# The bridge closes while its transport opens its port beyond the network's named nodes

[0042](0042-a-bridge-on-each-host-serves-the-mobile-app.md) puts the bridge on the host's loopback and leaves it to the user to run `tailscale serve`. The bridge then believes the login and the address in the headers of whatever connects, and asks `tailscale whois` about that address. That holds only while `tailscale serve` is what connects. With `tailscale funnel` on the same port, the pairing page and everything read before a device authenticates are on the internet. With a plain TCP forward (`tailscale serve --tcp`), the headers are the caller's own, so any node of the tailnet names itself. enclos checked neither.

So the bridge reads the transport's own settings (`tailscale serve status --json`) when it starts and every 30 seconds:

- a funnel on a `host:port` whose handler proxies to the bridge's port, or a TCP forward to it, **closes the bridge**: it takes no connection at all, the pairing page and the task boards included, says why on stderr, and opens again once the settings no longer hold it;
- settings that cannot be read change nothing: a closed bridge stays closed, and an open one stays behind `tailscale whois`, which fails with the same daemon;
- `enclos app serve` says what the settings hold when it starts, instead of only printing the command to run.

Noise and the device's key do not depend on any of this. The check keeps the tailnet as a layer in front of them.

Two smaller changes keep one tailnet node, and one sandbox, from standing in the way:

- At most 4 connections not yet authenticated per caller's address, out of 64 in all (16 before, shared by every caller), and each `tailscale` command is given 5 seconds.
- `tailscale` is run from a fixed list of absolute paths, never from the PATH, and a copy only root can change is tried first. `enclos logs` runs `/usr/bin/tail`.

## Runtimes

Generic: none of this reads a runtime, and it is the same for every runtime.

## Consequences

- A funnel turned on while the bridge runs is open for up to 30 seconds.
- A `tailscale` installed elsewhere than `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/snap/bin`, `/opt/homebrew/bin` or the Mac app is not found.
- Not covered: another program that forwards to the bridge's port (a reverse proxy, an SSH forward), and a local process that writes the headers itself. A `tailscale` in a folder the user writes can still be replaced by an `autonomous` sandbox, since nothing keeps that path as enclos's own program is kept ([0058](0058-an-autonomous-template-writes-everywhere-but-keys.md)).
