---
status: proposed
---

# The proxy refuses the host's own addresses, and takes an attached network as private

[0017](0017-proxy-connects-only-to-validated-addresses.md) judges an address by its range alone. A globally routable address is then reachable whoever holds it. On a host with a public IPv4 address, or any global IPv6 address, that includes the host itself: a sandbox reaches whatever the host serves on every address, which 0017's own consequence ("local services on the host are unreachable by design") rules out. On a network with IPv6, it also includes the printers, storage and router of the same link by their global addresses, without the `private` opt-in.

So the proxy also reads the host's interfaces, each time it checks an address:

- **An address of the host itself is always blocked**, whatever its range, as loopback is. The `private` opt-in does not unlock it, so the host's tailnet address is out of reach too.
- **A global address inside a network one of the host's interfaces is attached to is private**: reachable only for an allowed host named in the `private` opt-in, and denied as `private-address` otherwise.
- An IPv6 form that carries an IPv4 address is judged by that address here too.
- When the interfaces cannot be read, every destination is refused as `blocked-address` until they can.

The policy's own checks (`policy show`, `policy test`, validation of an allowlist entry) stay on the ranges: what a policy means must not change with the network the host is on. Only the proxy's decision at connect time reads the interfaces.

Access to a service on the host stays what 0017 says: a host-service forward, not an exception here.

## Considered options

- **Compare with the host's own addresses only:** closes the host's services, and leaves the local network open over IPv6, which the README says is closed.
- **Ask the kernel by binding the address:** needs no interface list, but says nothing about the attached network.
- **Read the interfaces once at start:** a laptop changes network while the proxy runs.

## Consequences

- A server whose public address shares the host's subnet, as some hosting networks give, needs the `private` opt-in.
- Addresses behind a router that are not on the host's own link (another VLAN with global IPv6) are still taken as global.
- enclos depends on the `nix` crate for `getifaddrs`, with no `unsafe` of its own.
