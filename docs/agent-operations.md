# Operating several agents

Use this checklist on an installed build that supports pause. Check the installed
version's help before relying on a control. Start with one disposable project.

## Sandbox boundaries

The policy boundary is the sandbox. Agents sharing one also share its files
and network policy. Put unrelated work in separate sandboxes. Give an agent a
dedicated sandbox when you need to pause it independently.

Start with `enclos sandbox create lab --template minimal`. Install the runtime
following [Getting started](getting-started.md). Check `enclos policy show lab`
against the intended workspace and provider. Allow only the specific provider
hosts you need. Minimal narrows network access. The [file read
rules](../README.md#files-and-network-together) still matter. Do not place
unrelated sensitive data on a shared worker machine.

## Runtimes

See the [capability matrix](https://github.com/victorbonnet/enclos/pull/487).
Use a separate test assignment per runtime.

| Check | Hermes | OpenClaw |
| --- | --- | --- |
| Checkpoint | Create a review routine with Home delivery if offered | Review the runtime's existing schedules. The channel lists and reads them only |
| Decision | Ask for a choice on a held task and answer once | Ask for an ordinary choice in chat. Native question text does not confer card controls |
| Confirmation | Verify the next task state and the agent's acknowledgement | Verify the reply and the runtime result |
| Stop | Pause the sandbox and inspect remaining sessions | Same |

## Before leaving work unattended

1. Set a completion criterion, next checkpoint, permitted actions and stop conditions. Record the initial usage. A prompt alone cannot enforce a spending limit.
2. Confirm the runtime can report progress to Home after the app closes. Check the [sleeping phone exercise](push-setup.md#sleeping-phone-exercise).
3. Rehearse `enclos sandbox pause lab` on a test sandbox. Read the result and `enclos sandbox list`. Check what still runs. Pause targets runtime services and leaves existing sessions and proxies in place. It does not block other commands: `enclos connect`, `enclos exec` and `enclos sandbox start` can restart runtime services during the pause, without `enclos sandbox resume`.
4. Use `enclos sandbox resume lab` only when ready. Verify the runtime comes back and no already-completed action repeats. Host-wide pause is `enclos sandbox pause --all`. It affects other projects too.
5. Increase the number of agents only after checking the previous batch. At 10, 50 and 100 agents, record the number of expected decisions and the number seen after reconnect. Include one offline source, one team wait, and an answered card. Check a sandbox at the 100-task bound and a source above 32 holds separately. A truncated list cannot prove that omitted work finished.
