# Ops playbooks: what we learned running a team of agents

**Status: notes for the [ops agent](ops-agent.md), parked until after the next release.** Each playbook is symptom → check → fix → verify, from incidents on a host running a team of ten Hermes agents on one kanban board (Hermes 0.23, late 2026). Private details (paths of one host, card ids, repositories) are kept out; host-specific notes live on the host. Commands are run as `enclos exec <sandbox> -- <command>`.

## 1. The board stalls: cards held by the agents' own caution

**Symptom.** No worker started for hours; the board shows 0 ready, many blocked, and the cards that wait on them in todo.

**Check.** Read each blocked card's latest block reason (`hermes kanban show <id>`, or the `task_events` table read-only). Sort them:
- *Self-imposed holds*: "the provider refused, do not retry or route around it", "two corrections and the concern persists, please direct", "this headless session cannot show the images", "no app connection to ask the person". These are not waiting on anything outside the team.
- *Missing capability*: "this session has no board unblock/archive tools" (see 2).
- *Real waits*: a question the person must answer, a permission only the person can grant.

**Fix.**
- A provider refusal is a reason to switch harness, not to stop: `hermes kanban set-model --provider <other> <id> <model>`, a comment with the new harness assignment, then `hermes kanban unblock <id>`. Do not tell the agent to work around a refused operation; tell it to stop and report the exact command and the refusing layer if it is refused again.
- A review loop past two rounds: decide (one bounded last fix, or ship with a follow-up issue), then release.
- A coordination card whose only job was the refusal: archive it with a comment.
- Real waits: bring them to the person directly, with the evidence (send the images; ask with the options).

**Verify.** Within a dispatcher tick the released cards are `running` with the new model; the stats show ready or running counts above zero.

## 2. A worker card that needs board routing blocks forever

**Symptom.** A card assigned to the coordinating agent (Hermes's built-in agent, usually) blocks with "no native board tools" and is woken again and again by a watchdog.

**Cause.** A board worker runs in a session without the board-changing tools, and its instructions forbid shelling out to the board CLI. Routing (unblock, archive, promote, link) happens only in a cron job or an interactive session.

**Fix.** Do not put routing work on cards. Give it to the scheduled triage job, or do it from the host. Close or archive such cards once their routing is done.

**Verify.** The card stops reappearing in the watchdog's wake list.

## 3. The oversight job knows the rules and does not apply them

**Symptom.** The triage cron job's prompt says "a card held only by these reasons is runnable: release it", yet it answers `[SILENT]` or reports "I did not release work held by a refusal". The coordinating agent writes a note applying the rules, then retracts it.

**Cause.** The model itself: it keeps earlier dispositions above newer written rules. More prompt text did not change it.

**Fix.** Pin the job to another model: `hermes cron edit <job> --provider <other> --model <model>`. Keep workers on any model; the job that releases work is the one that must follow the rules.

**Verify.** The job's next output (`~/.hermes/cron/output/<job>/`) lists cards it changed.

## 4. A dependency points the wrong way

**Symptom.** An implementation card waits in todo while its security review waits, parked, for that implementation.

**Check.** The card's parents: a review or gate listed as a parent of the work it reviews.

**Fix.** `hermes kanban unlink <review> <implementation>`, and tell the review card it runs on the new head when the implementation is done.

## 5. A GitHub App permission the App has, but the token lacks

**Symptom.** Pushes that change `.github/workflows/` are rejected for a missing `workflows` permission, although the App has it.

**Cause.** The host-side token renewer asks GitHub for an explicit permission list, which narrows the token; the permission was not on the list.

**Fix.** Add the permission to the renewer's list, then renew once. Order matters: if the App lacks a permission the renewer asks for, renewal fails outright and the team loses GitHub until it is fixed.

**Verify.** The renewer's status file lists the permission.

## 6. Constant context compaction

**Symptom.** The coordinating agent posts "compressing context" on almost every turn and each turn takes minutes longer.

**Cause.** `compression.threshold_tokens` set well below the agent's baseline: with a large system prompt and tool schemas, the baseline after compaction can be 40–60k tokens, so a 60k threshold compacts every turn.

**Fix.** Raise the threshold with room above the baseline (150k on a 500k window). Hermes hot-reloads it; no restart.

**Verify.** Count `context compression started` lines in the agent's log over an hour.

## 7. Parked cards with no wake-up

**Symptom.** Cards in `scheduled` wait on results that already arrived.

**Cause.** "Wait on subscriptions" did not fire, and the triage digest skipped scheduled cards.

**Fix.** The triage job lists scheduled cards with new comments or parked over 12 hours, turns arrived verdicts into fix cards, and unblocks the parked card.

## Seen, not yet diagnosed

- The gateway log fills with `receipt refused: storage_unavailable` warnings from local session recovery, several per second, with disk space free.
- One-shot cron jobs accumulate disabled after their run (dozens), cluttering `hermes cron list`.
- `hermes cron run` through `enclos exec` ends with the session before the job runs; wait for the schedule instead.
