//! Completion of a write whose extension is published before its payload enters the cache.

use super::*;
use crate::request::file_info::{PreparedWriteGrowth, PreparedWritePublication, WriteRoute};

impl MutationRequestOperation {
    /// Hands the payload of the published extension to a worker, together with the exclusion that
    /// hides the new range until the copy ends.
    ///
    /// The oplock exclusion of the written stream stays with this operation, so no caching grant
    /// can precede the payload.
    pub(super) fn begin_growth_copy(
        mut self: Box<Self>,
        mut owned: OwnedIrp,
        growth: PreparedWriteGrowth,
        streams: &mut crate::state::PreparedStreamPublication,
        checkpoint: Option<ext4_core::EpochSequence>,
        publication_failure: Option<DriverError>,
    ) -> OperationTransition {
        while self.metadata_oplocks.pop().is_some() {}
        if growth.reserved {
            crate::request::file_info::publish_allocation_reservation(&mut owned.request());
        }
        let exclusion = match publication_failure.map_or_else(
            || streams.take_growth(growth.node),
            // Without a coherent size projection the cache cannot take the payload either.
            Err,
        ) {
            Ok(exclusion) => exclusion,
            Err(error) => return self.complete_error(owned, error),
        };
        let PreparedWriteGrowth {
            file_object,
            node: _,
            start,
            offset,
            length,
            appends: _,
            reserved: _,
            publication,
        } = growth;
        self.state = MutationOperationState::CopyingGrowth {
            publication,
            start,
            checkpoint,
        };
        OperationTransition::SubmitPassiveWork {
            work: crate::irp::PassiveWork::CopyGrowth {
                exclusion,
                file_object,
                owned,
                offset,
                length,
            },
            suspended: self,
        }
    }

    /// Completes the write once the cache holds its payload. Otherwise the request writes the
    /// same range again as an ordinary write, because its extension cannot be withdrawn.
    pub(super) fn finish_growth_copy(
        mut self: Box<Self>,
        owned: OwnedIrp,
        publication: PreparedWritePublication,
        start: ext4_core::FileOffset,
        checkpoint: Option<ext4_core::EpochSequence>,
        result: DriverResult<()>,
        access: &mut MountedVolumeAccess<'_>,
    ) -> MutationStep {
        if result.is_err() {
            if let PreparedMutationRequest::DataWrite { route, .. } = &mut self.request {
                *route = WriteRoute::Extended(start);
            }
            if let Err(error) = self.readmit(access) {
                return MutationStep::Transition(self.complete_error(owned, error));
            }
            return self.restart_resolution(owned, None, None, access);
        }
        drop(self.oplock_mutation.take());
        let completion = TopLevelCompletion::Normal(publication.publish());
        let Some(epoch) = checkpoint else {
            return MutationStep::Transition(OperationTransition::Complete(
                self.prepare_success(owned, completion),
            ));
        };
        self.state =
            MutationOperationState::AwaitingDurability(DurabilityAcknowledgment::Terminal {
                owned,
                completion,
                publication_failure: None,
            });
        MutationStep::Transition(OperationTransition::Wait {
            condition: WaitCondition::Barrier(Barrier::Journal(JournalGoal::Checkpointed(epoch))),
            suspended: self,
        })
    }
}
