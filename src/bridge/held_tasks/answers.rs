use super::*;

impl Hub {
    /// A device's `held_task.answer` (ADR 0073), checked as a
    /// resume is and taken: logged, then the card marked `answered`, at its
    /// revision, so the same answer is never taken twice, and sent to the
    /// person's devices. What the caller then sends the agent as the
    /// person's message, in the card's conversation, with the card as it
    /// now is. `Err` is the answer to send now, with nothing taken.
    pub(in crate::bridge::server) fn held_task_answer(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        original: &MessageId,
        request: &ResumeRequest,
        answer: &HeldTaskAnswer,
    ) -> Result<(ConversationId, AnswerMessage, HeldTaskInfo), ErrorBody> {
        let refuse = |code, why: &str| failure(original.clone(), code, why);
        let admission = self
            .held_tasks
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let card = self
            .held_task_authority(store, device, person, request)
            .and_then(waiting)
            .map_err(|(code, why)| refuse(code, why.as_str()))?;
        let said = answer
            .message(&card.info)
            .map_err(|why| refuse(ErrorCode::BadMessage, why.as_str()))?;
        // A resume of this card on its way to the runtime: the person's
        // answer could tell the agent the opposite of what is running.
        let resuming = admission
            .pending
            .values()
            .any(|p| p.request.agent == request.agent && p.request.task == request.task);
        if resuming {
            return Err(refuse(
                ErrorCode::Conflict,
                "Another action on this task is in progress. Refresh before answering.",
            ));
        }
        // The answer goes in the card's conversation as the person's
        // message: one that could not take it is said now, not taken.
        let conversation = card.info.conversation.as_str();
        let usable = store.conversation_of(conversation).and_then(|found| {
            Ok(found.is_some_and(|(_, _, owner)| owner == person)
                && !store.deletion_started(conversation)?)
        });
        match usable {
            Ok(true) => {}
            Ok(false) => {
                return Err(refuse(
                    ErrorCode::Conflict,
                    "The agent's Home cannot take a message now. Nothing was sent.",
                ));
            }
            Err(e) => {
                eprintln!(
                    "enclos app: cannot read a held task's conversation for {}: {e}",
                    request.agent
                );
                return Err(refuse(ErrorCode::Internal, NOT_READ));
            }
        }
        // No answer the log cannot name: the agent would act on it with no
        // record of who answered.
        let entry = format!("{} {} {}", request.agent, request.task, answer.kind());
        if !log_answer(store, &device.id, person, &entry) {
            return Err(refuse(ErrorCode::Internal, NOT_READ));
        }
        let agent_served = self.serves(&request.agent);
        let order = self
            .held_sync_order
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        let taken = store
            .answer_held_task(
                &request.agent,
                request.task.as_str(),
                request.revision,
                &said.answer,
            )
            .map_err(|e| {
                eprintln!(
                    "enclos app: cannot record a held task's answer for {}: {e}",
                    request.agent
                );
                log_answer(store, &device.id, person, &format!("{entry} unknown"));
                refuse(ErrorCode::Internal, NOT_READ)
            })?;
        drop(admission);
        let Some(change) = taken else {
            drop(order);
            log_answer(store, &device.id, person, &format!("{entry} conflict"));
            return Err(refuse(ErrorCode::Conflict, CHANGED));
        };
        log_answer(store, &device.id, person, &format!("{entry} taken"));
        let info = change.card.info.clone();
        self.publish_held_ordered(store, vec![change], order, agent_served);
        Ok((card.info.conversation, said, info))
    }

    /// The person's message answering `request`'s card could not be stored
    /// or given to the agent: the card, still answered with `answer`, is
    /// held again, so the person can answer once more; logged as not sent.
    pub(in crate::bridge::server) fn held_task_unanswered(
        &self,
        store: &Store,
        device: &Device,
        person: &str,
        request: &ResumeRequest,
        kind: &str,
        answer: &str,
    ) {
        log_answer(
            store,
            &device.id,
            person,
            &format!("{} {} {kind} not sent", request.agent, request.task),
        );
        let agent_served = self.serves(&request.agent);
        let order = self
            .held_sync_order
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        match store.unanswer_held_task(&request.agent, request.task.as_str(), answer) {
            Ok(Some(change)) => {
                self.publish_held_ordered(store, vec![change], order, agent_served);
            }
            Ok(None) => drop(order),
            Err(e) => {
                drop(order);
                eprintln!(
                    "enclos app: cannot hold again a held task whose answer was not sent, of {}: {e}",
                    request.agent
                );
            }
        }
    }
}
