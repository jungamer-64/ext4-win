//! Later windows of one read whose transfers share the lower round trip of the first.

use super::*;

/// Bytes requested from the core at a time.
const WINDOW: usize = 4096;
/// Windows in the file, enough for two groups and a remainder.
const WINDOWS: usize = 19;

/// What the simulated host does with the transfers of each group.
#[derive(Clone, Copy)]
enum Host {
    /// Issues up to this many peers and returns them before the first member, last issued first.
    Issues(usize),
    /// Reports a device failure for one issued peer.
    FailsPeer,
    /// Delivers the first member although a peer is still in flight.
    LosesPeer,
}

/// Payload byte at one file position. Neighboring windows and blocks differ.
fn pattern(position: usize) -> u8 {
    u8::try_from(position.wrapping_div(512).wrapping_add(position) % 251).unwrap_or(0)
}

/// Fixture with one patterned file, mounted again so that no metadata is cached.
fn patterned() -> Result<(Fixture, FileNodeId)> {
    let mut fixture = Fixture::new()?;
    let file = fixture.a;
    let bytes: Vec<u8> = (0..WINDOW * WINDOWS).map(pattern).collect();
    fixture.mutate(|pass| {
        let file = pass.file(file)?;
        pass.write_file_range(file, FileOffset::ZERO, &bytes)
    })?;
    fixture.remount()?;
    Ok((fixture, file))
}

/// Offset of one window in the file.
fn window_offset(window: usize) -> Result<FileOffset> {
    Ok(FileOffset::from_bytes(
        u64::try_from(
            window
                .checked_mul(WINDOW)
                .ok_or(Error::ArithmeticOverflow)?,
        )
        .map_err(|_| Error::ArithmeticOverflow)?,
    ))
}

/// Reads the whole file window by window as one operation, resuming after delivered windows.
/// Returns the bytes and the largest group and number of lower round trips.
fn read_windows(
    fixture: &mut Fixture,
    file: FileNodeId,
    host: Host,
) -> Result<(Vec<u8>, usize, usize)> {
    let mut delivered = Vec::new();
    let mut operation = EpochReadOperation::new(&fixture.profile);
    let mut event = StorageEvent::Admitted;
    let (mut largest, mut trips) = (0, 0);
    loop {
        let transition = operation.run(
            event,
            fixture
                .coordinator
                .read_context(fixture.cache.access(&fixture.epoch))?,
            fixture.crypto.as_mut(),
            |pass| {
                assert!(!pass.admit_read_ahead(), "no read is waiting yet");
                let mut window = [0; WINDOW];
                for index in delivered.len().div_euclid(WINDOW)..WINDOWS {
                    match pass.read_file(file, window_offset(index)?, &mut window) {
                        Ok(count) => {
                            assert_eq!(count.as_usize(), WINDOW);
                            delivered.extend_from_slice(&window);
                        }
                        Err(Error::OperationSuspended) => {
                            for later in index.saturating_add(1)..WINDOWS {
                                if !pass.admit_read_ahead() {
                                    break;
                                }
                                match pass.read_file(file, window_offset(later)?, &mut window) {
                                    Ok(_) | Err(Error::OperationSuspended) => {}
                                    Err(error) => return Err(error),
                                }
                            }
                            return Err(Error::OperationSuspended);
                        }
                        Err(error) => return Err(error),
                    }
                }
                Ok(())
            },
        );
        let (first, mut suspended) = match transition {
            ReadTransition::SubmitLower { request, suspended } => (request, suspended),
            ReadTransition::Complete(result) => {
                result?;
                return Ok((delivered, largest, trips));
            }
        };
        let limit = match host {
            Host::Issues(limit) => limit,
            Host::FailsPeer | Host::LosesPeer => usize::MAX,
        };
        let ready = suspended.reserve_peers(512).min(limit);
        let mut issued = Vec::new();
        for _ in 0..ready {
            issued.push(suspended.issue_peer(512).ok_or(Error::DeviceIo)?);
        }
        largest = largest.max(issued.len().saturating_add(1));
        trips = trips.checked_add(1).ok_or(Error::ArithmeticOverflow)?;
        while let Some((peer, request)) = issued.pop() {
            assert!(!suspended.peers_returned());
            match host {
                Host::Issues(_) => suspended.join_peer(peer, fixture.disk.complete(request)?),
                Host::FailsPeer => suspended.join_peer(
                    peer,
                    StorageCompletion::failure(
                        CompletedStorageTransfer::from_request(request),
                        Error::DeviceIo,
                    ),
                ),
                Host::LosesPeer => {}
            }
        }
        event = StorageEvent::StorageCompleted(fixture.disk.complete(first)?);
        operation = suspended;
    }
}

#[test]
fn later_windows_share_lower_round_trips_without_changing_the_bytes() -> Result<()> {
    let expected: Vec<u8> = (0..WINDOW * WINDOWS).map(pattern).collect();
    let mut trips = Vec::new();
    for peers in [0, 3, usize::MAX] {
        let (mut fixture, file) = patterned()?;
        let (bytes, largest, count) = read_windows(&mut fixture, file, Host::Issues(peers))?;
        assert_eq!(bytes, expected);
        assert_eq!(largest, peers.saturating_add(1).min(MAX_GROUP_TRANSFERS));
        trips.push(count);
    }
    // The metadata reads before the first window stay serial; only payload shares a trip.
    let [serial, partial, full] = trips.as_slice() else {
        return Err(Error::DeviceIo);
    };
    assert_eq!(
        serial - full,
        WINDOWS - WINDOWS.div_ceil(MAX_GROUP_TRANSFERS)
    );
    assert_eq!(serial - partial, WINDOWS - WINDOWS.div_ceil(4));
    Ok(())
}

#[test]
fn a_failed_or_missing_peer_fails_the_read_that_requires_it() -> Result<()> {
    for host in [Host::FailsPeer, Host::LosesPeer] {
        let (mut fixture, file) = patterned()?;
        assert!(matches!(
            read_windows(&mut fixture, file, host),
            Err(Error::DeviceIo)
        ));
    }
    Ok(())
}

/// A single user window crossing a backwards physical boundary has two
/// required transfers. Neither the head nor the tail includes a gap.
#[test]
fn separated_window_tail_can_complete_before_its_head() -> Result<()> {
    let mut trips = Vec::new();
    for host in [
        Host::Issues(0),
        Host::Issues(1),
        Host::FailsPeer,
        Host::LosesPeer,
    ] {
        let mut fixture = Fixture::new()?;
        let file = fixture.a;
        fixture.mutate(|pass| {
            let selected = pass.file(file)?;
            pass.write_file_range(selected, window_offset(2)?, &[0x77; WINDOW])?;
            pass.write_file_range(selected, window_offset(1)?, &[0x31; WINDOW])
        })?;
        fixture.remount()?;
        let mut operation = EpochReadOperation::new(&fixture.profile);
        let mut event = StorageEvent::Admitted;
        let mut count = 0_usize;
        let mut peers = 0_usize;
        let mut buffer = vec![0; 2 * WINDOW];
        let result = loop {
            let transition = operation.run(
                event,
                fixture
                    .coordinator
                    .read_context(fixture.cache.access(&fixture.epoch))?,
                fixture.crypto.as_mut(),
                |pass| pass.read_file(file, window_offset(1)?, &mut buffer),
            );
            match transition {
                ReadTransition::Complete(result) => break result,
                ReadTransition::SubmitLower {
                    request,
                    mut suspended,
                } => {
                    count += 1;
                    if !matches!(host, Host::Issues(0)) && suspended.reserve_peers(512) != 0 {
                        let (peer, tail) = suspended.issue_peer(512).ok_or(Error::DeviceIo)?;
                        peers += 1;
                        match host {
                            Host::Issues(_) => {
                                suspended.join_peer(peer, fixture.disk.complete(tail)?)
                            }
                            Host::FailsPeer => suspended.join_peer(
                                peer,
                                StorageCompletion::failure(
                                    CompletedStorageTransfer::from_request(tail),
                                    Error::DeviceIo,
                                ),
                            ),
                            Host::LosesPeer => {}
                        }
                    }
                    event = StorageEvent::StorageCompleted(fixture.disk.complete(request)?);
                    operation = suspended;
                }
            }
        };
        assert_eq!(peers, usize::from(!matches!(host, Host::Issues(0))));
        match host {
            Host::Issues(_) => {
                assert_eq!(result?.as_usize(), 2 * WINDOW);
                assert_eq!(buffer.get(..WINDOW), Some([0x31; WINDOW].as_slice()));
                assert_eq!(buffer.get(WINDOW..), Some([0x77; WINDOW].as_slice()));
                trips.push(count);
            }
            Host::FailsPeer | Host::LosesPeer => assert_eq!(result, Err(Error::DeviceIo)),
        }
    }
    let [serial, grouped] = trips.as_slice() else {
        return Err(Error::DeviceIo);
    };
    assert_eq!(*serial, grouped + 1);
    Ok(())
}
