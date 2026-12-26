---
status: proposed
---

# A denied policy request stays denied across policy changes

Amends [0046](0046-the-hosts-person-approves-sandbox-policy-scopes-from-the-phone.md), under which a denial held only for the policy active at the time, and a refusal by the proxy after it could ask again under a later one.

A policy request is identified by its sandbox, its access and the active policy. Approving anything therefore made every earlier denial askable again: an agent refused one access had only to wait for the next approval, and the person was asked the same question until they tired of it. The cap of 50 waiting requests did not help against one site or folder asked for in many near copies.

Decision:

- **A denial is of the access, not of the access under one policy.** For 30 days after it, the bridge stores no request for the same access of the same sandbox and notifies nobody, whatever the policy becomes. An agent is told that the person denied it; a proxy refusal stays quiet. After that it may be asked again, as a new request, under the same policy too: each denial stays on record.
- **The person can allow it at any time**, by granting it in the sandbox's policy from the app or on the host. No separate list of denials has to be cleared: a granted access is not asked for.
- **Near copies are few at once.** A sandbox may have at most 5 requests waiting, or denied within the last day, for one site (the last two labels of the name), one address network (/24, or /64 for IPv6) or one folder. Past that an agent is told so, and a proxy refusal waits for a later collection. This only limits questions: a grant stays exact.

Closing a request is still not a denial ([0054](0054-closing-a-policy-request-is-not-a-denial.md)) and holds for the active policy only. Approved and failed requests are as before.

Considered options: a denial with no end would need its own way to be lifted, for a decision the person may have forgotten; ending it on a change to the same access alone would still leave a way to provoke the question. Grouping sites by the public suffix list would be exact, but needs a list to ship and keep current for what is only a limit on questions.

## Runtimes

Generic: the bridge applies this to every runtime's requests and to the proxy's refusals. Hermes and OpenClaw get the answer through the refusal they already handle for a decided request.
