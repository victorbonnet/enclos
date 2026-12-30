---
status: accepted
---

# Milestone 1 installs each runtime inside its sandbox's home

ADR 0015 planned one shared runtime under `runtimes/`, read-only to every sandbox. Hermes does not fit that yet: its installer puts its code, its own Python and Node, and its browser tools inside the Hermes home, and Hermes updates itself there. In milestone 1 each sandbox therefore gets its own install, made by the runtime's own installer running inside the sandbox, under its compiled policy and through its proxy. enclos downloads the installer on the host and runs it only if its SHA-256 is the one reviewed; a changed installer is refused until enclos is updated. (Superseded by [0029](0029-runtime-installers-run-as-served.md): the installer runs as the runtime serves it, and the audit entry names its SHA-256.)

## Consequences

- In the prototype, an install took about 2.4 GB per sandbox (Hermes 0.22.2 with its browser tools) and several minutes. The installer script was pinned until [0029](0029-runtime-installers-run-as-served.md); the Hermes version it installs never was: it is whatever the stable channel serves at install time.
- Agents can modify their runtime's installation, since it lives in the writable home. That is within the threat model ([0014](0014-threat-model-accidental-damage.md)): it can damage only its own sandbox.
- The adapter's endpoints include the installer's download hosts (GitHub, PyPI, npm, nodejs.org, the browser downloads). Some are broad, and allowing them grants what they serve.
- Before the installer runs, enclos may save the policy overrides confirmed in the install plan. Those overrides can become active even if the install fails. On a first install, enclos records the runtime as installed after the installer exits 0 and the receipt check passes. Only then does enclos resolve the policy with the adapter's destinations.
- If a first install fails before enclos records the runtime, it leaves no runtime recorded and adds no adapter destinations. enclos can also return an error after recording the runtime, even after resolving the policy with those destinations. An error from closing the audit entry can propagate unchanged, without saying that enclos has already recorded the runtime and resolved the policy. A failed reinstall keeps the runtime recorded. Failed-install cleanup attempts to re-resolve the saved active and (if present) pending overrides against the installed runtime's destinations and current enclos inputs rather than reading `policy.toml` again; an unapplied edit to `policy.toml` is left untouched, and a cleanup failure can leave that step incomplete. Edits to `policy.toml` and files written in the home may remain after a failed install.
- A shared, read-only runtime stays the goal (ADR 0015) for when a runtime can run from one.
