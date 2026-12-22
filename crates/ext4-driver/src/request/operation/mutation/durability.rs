//! Shared journal and checkpoint transfer sequencing, independent of any request completion.

use super::*;

/// The exact next media command or the independently verified durability result.
pub(super) enum DurabilityStep<Phase, Done> {
    Submit(StorageRequest, Phase),
    Finished(Done),
}

impl CommitIoPhase {
    /// Explicit fences in the precommit plan separate independent write groups.
    pub(super) fn precommit(
        sequence: StorageRequestSequence<JournalPayloadDurability>,
    ) -> (StorageRequest, Self) {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => {
                let phase = if matches!(request, StorageRequest::Flush { .. }) {
                    Self::PrecommitFlush { pending: suspended }
                } else {
                    Self::PrecommitWrite {
                        pending: suspended.into(),
                    }
                };
                (request, phase)
            }
            StorageRequestSequenceStep::Finished(next) => {
                let (request, pending) = next.submit();
                (request, Self::JournalFlush { pending })
            }
        }
    }

    /// Only an accepted write, not a barrier completion, confirms an ordinary pre-visibility effect.
    pub(super) const fn writes(&self) -> bool {
        matches!(self, Self::PrecommitWrite { .. } | Self::CommitWrite { .. })
    }

    /// Consumes exactly one matching transfer and advances the ordered journal protocol.
    /// # Errors
    /// Rejects a foreign/short transfer or failed ordered write, journal write, or barrier.
    pub(super) fn complete(
        self,
        completion: ext4_core::StorageCompletion,
    ) -> ext4_core::Result<DurabilityStep<Self, DurableMutation>> {
        let (request, phase) = match self {
            Self::PrecommitWrite { pending } => Self::precommit(pending.complete(completion)?),
            Self::PrecommitFlush { pending } => Self::precommit(pending.complete(completion)?),
            Self::JournalFlush { pending } => {
                let (request, pending) = pending.complete(completion)?.submit();
                (request, Self::CommitWrite { pending })
            }
            Self::CommitWrite { pending } => {
                let (request, pending) = pending.complete(completion)?.submit();
                (request, Self::CommitFlush { pending })
            }
            Self::CommitFlush { pending } => {
                return Ok(DurabilityStep::Finished(pending.complete(completion)?));
            }
        };
        Ok(DurabilityStep::Submit(request, phase))
    }
}

impl CheckpointIoPhase {
    /// Writes every pending home block before asking for filesystem durability.
    pub(super) fn home(
        sequence: StorageRequestSequence<HomeBlockDurability>,
    ) -> (StorageRequest, Self) {
        match sequence.advance() {
            StorageRequestSequenceStep::Submit { request, suspended } => (
                request,
                Self::HomeWrite {
                    pending: suspended.into(),
                },
            ),
            StorageRequestSequenceStep::Finished(next) => {
                let (request, pending) = next.submit();
                (request, Self::HomeFlush { pending })
            }
        }
    }

    /// Failures before clearing the journal retain the known durable published overlay.
    pub(super) const fn failure(&self) -> StorageFailureClass {
        match self {
            Self::HomeWrite { .. } | Self::HomeFlush { .. } => StorageFailureClass::Terminal,
            Self::CleanWrite { .. } | Self::CleanFlush { .. } => {
                StorageFailureClass::DurabilityUnknown { completed: 0 }
            }
        }
    }

    /// Consumes one exact home or journal-clear completion; only the last flush yields visibility.
    /// # Errors
    /// A wrong, short or failed transfer cannot retire the published overlay.
    pub(super) fn complete(
        self,
        completion: ext4_core::StorageCompletion,
    ) -> ext4_core::Result<DurabilityStep<Self, CheckpointPublication>> {
        let (request, phase) = match self {
            Self::HomeWrite { pending } => Self::home(pending.complete(completion)?),
            Self::HomeFlush { pending } => {
                let retire = match pending.complete(completion)? {
                    HomeBlockCompletion::Checkpointed(publication) => {
                        return Ok(DurabilityStep::Finished(publication));
                    }
                    HomeBlockCompletion::Retire(retire) => retire,
                };
                let (request, pending) = retire.submit();
                (request, Self::CleanWrite { pending })
            }
            Self::CleanWrite { pending } => {
                let (request, pending) = pending.complete(completion)?.submit();
                (request, Self::CleanFlush { pending })
            }
            Self::CleanFlush { pending } => {
                return Ok(DurabilityStep::Finished(pending.complete(completion)?));
            }
        };
        Ok(DurabilityStep::Submit(request, phase))
    }
}
