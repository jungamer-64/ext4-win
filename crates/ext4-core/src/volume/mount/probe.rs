//! Device discovery can identify a filesystem or candidate journal.
//! A loaded journal cursor is private to a fresh probe under mount ownership.

use super::*;

/// Non-forgeable proof that one concrete device was fully validated by the core probe path.
#[derive(Debug)]
pub struct ValidatedExternalJournal {
    /// Requirement satisfied by this exact validation.
    pub(super) requirement: ExternalJournalRequirement,
    /// Validated candidate device length.
    device_length: DeviceLength,
}

impl ValidatedExternalJournal {
    /// Validated external device length retained for driver storage ownership.
    #[must_use]
    pub const fn device_length(&self) -> DeviceLength {
        self.device_length
    }
}

/// Terminal classification of one external-journal candidate.
#[derive(Debug)]
pub enum ExternalJournalProbeOutcome {
    /// Candidate UUID differs and discovery may continue.
    Mismatch,
    /// Candidate exactly matches and is safe to attach under its current device ownership.
    Match(Box<ValidatedExternalJournal>),
}

/// One consuming transition of an external-journal probe.
#[derive(Debug)]
pub enum ExternalJournalProbeTransition {
    /// Submit one candidate-device read.
    SubmitLower {
        /// Owned external-journal request.
        request: crate::StorageRequest,
        /// Probe resumed only by the matching completion.
        suspended: Box<ExternalJournalProbeOperation>,
    },
    /// Probe completed with a mismatch, validated token, or structural error.
    Complete(Result<ExternalJournalProbeOutcome>),
}

/// Concrete completion-driven validator for one external-journal candidate device.
#[derive(Debug)]
pub struct ExternalJournalProbeOperation {
    /// Filesystem-derived requirement.
    requirement: ExternalJournalRequirement,
    /// Candidate device transcript used only before a token is minted.
    candidate: StorageTranscript,
}

impl ExternalJournalProbeOperation {
    /// Starts validation for one candidate device length.
    #[must_use]
    pub const fn new(requirement: ExternalJournalRequirement, device_length: DeviceLength) -> Self {
        Self {
            requirement,
            candidate: StorageTranscript::new(StorageTarget::ExternalJournal, device_length),
        }
    }

    /// Consumes one candidate event; only identity/geometry evidence survives discovery.
    #[must_use]
    pub fn advance(self: Box<Self>, event: crate::StorageEvent) -> ExternalJournalProbeTransition {
        let requirement = self.requirement;
        let device_length = self.candidate.len();
        match self.advance_loaded(event) {
            ExternalJournalLoadTransition::SubmitLower { request, suspended } => {
                ExternalJournalProbeTransition::SubmitLower { request, suspended }
            }
            ExternalJournalLoadTransition::Complete(result) => {
                ExternalJournalProbeTransition::Complete(result.and_then(|loaded| {
                    match loaded {
                        ExternalJournalLoad::Mismatch => Ok(ExternalJournalProbeOutcome::Mismatch),
                        ExternalJournalLoad::Match(_journal) => {
                            memory::try_box(ValidatedExternalJournal {
                                requirement,
                                device_length,
                            })
                            .map(ExternalJournalProbeOutcome::Match)
                        }
                    }
                }))
            }
        }
    }

    /// Integrates the exclusive probe read before continuing with the private cursor.
    /// # Errors
    /// Rejects a short, failed or unexpected candidate-device transfer.
    pub(super) fn complete(&mut self, completion: crate::StorageCompletion) -> Result<()> {
        self.candidate.complete(completion)
    }

    /// The mount reloads the cursor under its current ownership before replay admission.
    pub(super) fn advance_loaded(
        mut self: Box<Self>,
        event: crate::StorageEvent,
    ) -> ExternalJournalLoadTransition {
        let accepted = event.accept(&mut self.candidate);
        if let Err(error) = accepted {
            return ExternalJournalLoadTransition::Complete(Err(error));
        }
        let loaded = {
            let mut device = OperationDevice::new(&mut self.candidate);
            Journal::<LoadedJournal>::from_external_device(
                &mut device,
                self.requirement.journal_uuid,
                self.requirement.filesystem_uuid,
                self.requirement.home_space,
            )
        };
        match loaded {
            Err(Error::OperationSuspended) => match self.candidate.take_pending_request() {
                Ok(request) => ExternalJournalLoadTransition::SubmitLower {
                    request,
                    suspended: self,
                },
                Err(error) => ExternalJournalLoadTransition::Complete(Err(error)),
            },
            result => ExternalJournalLoadTransition::Complete(result),
        }
    }
}

/// A loaded cursor remains private to the active mount, never in a discovery token.
#[derive(Debug)]
pub(super) enum ExternalJournalLoadTransition {
    /// This loader owns the exact candidate transcript across its next read.
    SubmitLower {
        /// Exact exclusive-candidate read.
        request: crate::StorageRequest,
        /// Unique parser and transcript continuation.
        suspended: Box<ExternalJournalProbeOperation>,
    },
    /// Current candidate cursor or independent mismatch/failure.
    Complete(Result<ExternalJournalLoad>),
}

/// Read-only primary-device probe. It grants no recovery or media-write authority.
#[derive(Debug)]
pub struct MountProbeOperation {
    /// The primary bytes retained for the selected mount, avoiding an identity reread race.
    filesystem: StorageTranscript,
}
/// Probe suspension or a consumed preparation that can accept exactly one mount policy.
#[derive(Debug)]
pub enum MountProbeTransition {
    /// Only reads can be produced before policy selection.
    SubmitLower {
        /// Owned primary-device read.
        request: crate::StorageRequest,
        /// Sole continuation for its completion.
        suspended: Box<MountProbeOperation>,
    },
    /// Primary magic and UUID were observed; policy selection precedes complete validation.
    Complete(Result<ProbedMount>),
}
/// Captured primary identity retained across UUID-scoped policy selection.
///
/// Its UUID identifies policy, not a healthy filesystem: a damaged primary may require journal
/// repair, and ordinary mount validation must finish before any mounted state is published.
#[derive(Debug)]
pub struct ProbedMount {
    /// Captured primary reads become the mount's sole bootstrap transcript.
    pub(super) filesystem: StorageTranscript,
    /// UUID pinned before policy selection; journal recovery may not replace this identity.
    pub(super) uuid: FilesystemUuid,
}
impl MountProbeOperation {
    /// Starts a primary probe without any permission to mutate storage.
    pub const fn new(length: DeviceLength) -> Self {
        Self {
            filesystem: StorageTranscript::new(StorageTarget::Filesystem, length),
        }
    }
    /// Consumes a probe event until another read or the policy-selection boundary.
    #[must_use]
    pub fn advance(mut self: Box<Self>, event: crate::StorageEvent) -> MountProbeTransition {
        let accepted = event.accept(&mut self.filesystem);
        if let Err(error) = accepted {
            return MountProbeTransition::Complete(Err(error));
        }
        let result = {
            let mut device = OperationDevice::new(&mut self.filesystem);
            Superblock::probe_uuid(&mut device)
        };
        match result {
            Ok(uuid) => MountProbeTransition::Complete(Ok(ProbedMount {
                filesystem: self.filesystem,
                uuid,
            })),
            Err(Error::OperationSuspended) => match self.filesystem.take_pending_request() {
                Ok(request) => MountProbeTransition::SubmitLower {
                    request,
                    suspended: self,
                },
                Err(error) => MountProbeTransition::Complete(Err(error)),
            },
            Err(error) => MountProbeTransition::Complete(Err(error)),
        }
    }
}
