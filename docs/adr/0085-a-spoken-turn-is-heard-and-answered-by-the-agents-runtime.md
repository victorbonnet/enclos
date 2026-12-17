---
status: proposed
---

# A spoken turn is heard and answered by the agent's runtime

Context: a person wants to talk with one agent without looking at or touching the phone (enclos-app issue 140). Something has to turn their speech into text and the agent's reply into speech. The phone could do both, and the protocol would carry text as it does today. The host's person asked instead that speech be the runtime's own, so that an agent sounds and listens as its runtime is set up to, on every device.

Decision: a spoken turn is an ordinary message of a conversation, marked `spoken`. The device records one voice clip and sends it as a message with a file ([ADR 0076](0076-the-plugin-writes-files-a-person-sends-inside-its-sandbox.md), proposed); the bridge stores it and gives it to the agent's channel plugin, which asks its runtime to transcribe it, tells the bridge what was heard (`message.heard`), gives the runtime the words as the person's message, and sends the reply's audio from the runtime's speech synthesis as an attachment of a `message.out` marked `spoken`. A plugin that can do both names the capability `voice`; the bridge sends a spoken turn to no other plugin, and a device offers voice only for an agent that names it. The device decides when a turn ends and plays the reply; the bridge and the protocol know only the spoken turn, never a runtime's speech settings ([protocol.md](../protocol.md#spoken-turns)).

The spoken turns between opening voice mode and ending it are one voice conversation. It stays part of its conversation, and the app shows it there as one line with a short summary, which opens all of it. The device makes its id, the bridge keeps it with each turn and gives it to whatever answers one, and the agent is asked for the summary once it is idle. Keeping every spoken exchange in view was tried first: the host's person found that it buries the conversation.

Reason: the conversation stays one record, typed and spoken turns alike, kept by the bridge as every message is, and nothing new listens, streams or holds state: a spoken turn reuses the path, limits and refusals of a message with files. Speech in the runtime costs a turn's delay (the clip is sent whole, transcribed, answered, synthesized and fetched) and sends the person's voice to whatever speech service the runtime is configured with, through the sandbox's policy. A live audio stream would cut the delay, but neither runtime offers one to a channel plugin today, and it would need a second transport through the bridge.

## Considered options

- **A conversation of its own for voice.** Talking would interrupt nothing typed, and the conversation would hold a summary alone. But a runtime keeps each conversation apart, so the agent would not know by voice what was typed, nor the other way round, and the person mostly talks about work already under way.

## Runtimes

The generic concept is the spoken turn: a person's message that came as speech and is answered aloud.

- **Hermes.** The plugin transcribes the clip with Hermes's speech-to-text (`transcribe_audio`), gives the gateway the transcript as a voice message with a per-turn instruction to answer for the ear, and lets Hermes's own automatic speech for voice messages synthesize the reply, which the plugin sends as the spoken attachment. It names `voice` when Hermes reports speech-to-text enabled and its text-to-speech usable. A spoken message that comes while another turn runs is said only if Hermes gives it a turn of its own; merged into the running turn, it is answered as text. Hermes keeps the clip in the channel's folder until it expires (a day), as any file a person sent.
- **OpenClaw.** The plugin transcribes the clip with OpenClaw's media understanding (`transcribeAudioFile`), dispatches the transcript as the message with its source marked as voice and the same instruction, and synthesizes the final reply with OpenClaw's text-to-speech (`textToSpeech`). It names `voice` when both are available to it and its configuration does not turn audio understanding off (`tools.media.audio.enabled: false`); whether a speech provider would actually answer is not probed (to verify on a live gateway). The clip is deleted as soon as it is transcribed. A reply that could not be synthesized is said so in the gateway's log. The plugin takes the clip's bytes as the Hermes plugin takes a file's; it still takes no other file.
- **Voice conversations and summaries** need nothing of either runtime: both plugins name the message each answer replies to, which the bridge reads, and the summary is asked for as a typed message. To verify on a live gateway of each: that every part of an answer names its turn. One that names none shows in the conversation.
- **Where it is missing.** An agent whose plugin does not name `voice` has no voice button in the app. A spoken turn that cannot be transcribed is refused as a file the plugin could not take is, with a notice in the conversation; a reply that cannot be synthesized arrives as its text alone.

## Consequences

- A spoken turn is never signed as the host's person's own ([ADR 0077](0077-the-hosts-person-speaks-to-openclaw-with-its-owner-authority.md), proposed): its words are the sandbox's reading of the clip, not what the bridge saw the person send. On OpenClaw it therefore carries no owner authority.
- A runtime approval is not decided by voice. The transcript comes from inside the sandbox, so a spoken "yes" would be the sandbox reporting the person's consent, which a signed decision exists to prevent ([ADR 0060](0060-the-bridge-signs-runtime-approval-decisions.md), proposed). The plugin gives a transcript the checks a typed message gets; the app announces an approval and leaves it for the screen. Deciding by voice needs the confirmation recognised on the device, and its own ADR.
- What a typed message may do, a spoken one may: on Hermes a spoken "yes" answers a command confirmation (as before `/new`), which grants the agent nothing.
- On Hermes, audio the agent itself sends during a spoken turn (its own `text_to_speech`) is taken as the spoken reply.
- `message.heard` is not kept by the plugin until acknowledged: if it is lost on the plugin leg, the conversation shows the spoken message without its words. Once the bridge has the words, a device that missed them is told again at its next sync, for its person's latest 20 heard spoken messages; older ones stay without words on that device until it syncs from the start. Following transcripts as updates of their own was not built: a phone in voice mode is connected when its words come.
- A device knows its own spoken turn by `message.stored`, which the bridge sends to the device that sent it with the `seq` it was stored as: a `message` names no device, and two phones' clips can have the same size.
- A spoken turn stored for a plugin that no longer names `voice` is refused, not kept: kept, it would hold its conversation's later messages.

## To verify

Listed in the design's "Awaiting prototype verification": a real spoken turn end to end on each runtime, the delay a person waits, and whether the speech services reach through a sandbox's policy.
