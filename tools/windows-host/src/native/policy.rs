//! Future-mount policy administration over the secured control endpoint.
use super::control::{self, ControlError, Submission};
use ext4_control::{
    POLICY_REPLY_BYTES, PolicyReplacement, PolicyState, QUERY_POLICY_IOCTL, REPLACE_POLICY_IOCTL,
};
use ext4_core::FilesystemUuid;
use std::io;

/// Queries and, when required, reconciles the durable selection for subsequent mounts.
/// # Errors
/// Reports control-device preparation or policy query and decoding failure. If only
/// closing the handle fails, the error retains the observed policy state.
pub fn query_policy(uuid: FilesystemUuid) -> Result<PolicyState, ControlError<PolicyState>> {
    let mut output = [0; POLICY_REPLY_BYTES];
    control::request(
        QUERY_POLICY_IOCTL,
        &uuid.bytes(),
        &mut output,
        Submission::Query,
        |bytes| {
            PolicyState::decode(bytes)
                .and_then(|state| {
                    if state.selected.uuid == uuid {
                        Ok(state)
                    } else {
                        Err(ext4_control::Error::MalformedEncoding)
                    }
                })
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))
        },
    )
}
/// Saves one whole generation-checked policy for subsequent mounts, with no automatic retry.
/// # Errors
/// A preparation failure precedes submission. Exchange or reply decoding can leave the
/// replacement unacknowledged; a release error retains the decoded policy state.
pub fn replace_policy(
    replacement: PolicyReplacement,
) -> Result<PolicyState, ControlError<PolicyState>> {
    let mut output = [0; POLICY_REPLY_BYTES];
    control::request(
        REPLACE_POLICY_IOCTL,
        &replacement.encode(),
        &mut output,
        Submission::Replacement {
            uuid: replacement.next().uuid,
            expected_generation: replacement.expected_generation(),
        },
        |bytes| {
            replacement
                .decode_reply(bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, format!("{error:?}")))
        },
    )
}
