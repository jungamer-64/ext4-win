//! Read-only physical-layout comparison. Logical bytes and offsets are identical.

use super::{
    File, Path, TRANSFER, TransferMode, Write, combine_verification_and_cleanup, io, open,
    percentile, transfer,
};
use core::time::Duration;
use std::{
    io::{Seek, SeekFrom},
    time::Instant,
};

/// Sparse allocation units are initialized in a permutation before any timing.
const STRIPE: usize = 65536;
const LENGTH: usize = 128 * STRIPE;
const SAMPLES: usize = 1024;

/// # Errors
/// Preparation fails if the file contents or physical placement cannot be established.
fn populate(path: &Path, source: &[u8], dispersed: bool) -> crate::TaskResult<usize> {
    let mut file = File::create_new(path)?;
    let result = (|| -> crate::TaskResult<()> {
        if dispersed {
            let mut mark = std::process::Command::new("fsutil.exe");
            mark.args(["sparse", "setflag"]).arg(path);
            crate::process::run_checked(mark, "enable out-of-order allocation")?;
            let (stripes, tail) = source.as_chunks::<STRIPE>();
            if !tail.is_empty() || stripes.len() != 128 {
                return Err(io::Error::other("incomplete stripe geometry").into());
            }
            // An odd stride visits each of the 128 stripes exactly once.
            for n in 0_usize..128 {
                let index = n.wrapping_mul(53) % 128;
                let offset = index
                    .checked_mul(STRIPE)
                    .ok_or_else(|| io::Error::other("stripe offset"))?;
                file.seek(SeekFrom::Start(u64::try_from(offset)?))?;
                file.write_all(
                    stripes
                        .get(index)
                        .ok_or_else(|| io::Error::other("stripe index"))?,
                )?;
                // Complete allocation before the cache can reorder the next stripe.
                file.sync_all()?;
            }
        } else {
            file.write_all(source)?;
        }
        file.sync_all()?;
        Ok(())
    })();
    combine_verification_and_cleanup(result, windows_host::close_file(file).map_err(Into::into))?;
    if std::fs::read(path)? != source {
        return Err(io::Error::other("layout input failed full readback").into());
    }
    Ok(windows_host::dense_file_runs(path, LENGTH / 512)?)
}

/// # Errors
/// A partial read, unexpected byte or invalid trace coordinate invalidates the sample.
fn sample(file: &File, source: &[u8], width: usize) -> crate::TaskResult<(f64, f64)> {
    let mut backing = vec![0_u8; STRIPE + TRANSFER];
    let first = backing.as_ptr().align_offset(TRANSFER);
    let buffer = backing
        .get_mut(first..)
        .and_then(|tail| tail.get_mut(..width))
        .ok_or_else(|| io::Error::other("aligned read window"))?;
    let mut timings = Vec::new();
    timings.try_reserve_exact(SAMPLES)?;
    let mut elapsed = Duration::ZERO;
    let mut state = 0x7a17_ba1d_u32;
    for _ in 0..SAMPLES {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        // Both widths use 4 KiB aligned starts. The wide request can span two stripes.
        let offset = (usize::try_from(state)? % ((LENGTH - STRIPE) / TRANSFER + 1))
            .checked_mul(TRANSFER)
            .ok_or_else(|| io::Error::other("layout sample offset"))?;
        let position = u64::try_from(offset)?;
        let started = Instant::now();
        transfer(file, buffer, position, false)?;
        let latency = started.elapsed();
        elapsed = elapsed
            .checked_add(latency)
            .ok_or_else(|| io::Error::other("duration overflow"))?;
        timings.push(u64::try_from(latency.as_nanos())?);
        if source.get(offset..).and_then(|tail| tail.get(..width)) != Some(&*buffer) {
            return Err(io::Error::other("layout sample readback mismatch").into());
        }
    }
    #[expect(
        clippy::disallowed_methods,
        reason = "latency samples are bounded integers sorted after the transfer window"
    )]
    timings.sort_unstable();
    let mib = f64::from(u32::try_from(
        SAMPLES
            .checked_mul(width)
            .ok_or_else(|| io::Error::other("transfer count"))?,
    )?) / 1048576.0;
    Ok((mib / elapsed.as_secs_f64(), percentile(&timings, 99)?))
}

/// # Errors
/// Missing controls, unexpected extent placement or incomplete evidence reject this run.
pub(super) fn run(root: &Path, output: &Path, artifact: &str) -> crate::TaskResult<()> {
    let mut source = vec![0_u8; LENGTH];
    super::seed(&mut source)?;
    let mut report = File::create_new(output)?;
    let result = (|| -> crate::TaskResult<()> {
        for (layout, dispersed) in [("contiguous", false), ("dispersed", true)] {
            let path = root.join(layout);
            let runs = populate(&path, &source, dispersed)?;
            if (!dispersed && runs != 1) || (dispersed && runs < 32) {
                return Err(
                    io::Error::other(format!("{layout} fixture has {runs} physical runs")).into(),
                );
            }
            let file = open(&path, TransferMode::Unbuffered)?;
            let readings = (|| -> crate::TaskResult<()> {
                for width in [TRANSFER, STRIPE] {
                    for repetition in 0..5 {
                        let (mib_s, p99_us) = sample(&file, &source, width)?;
                        let row = serde_json::json!({"artifact_id":artifact,"layout":layout,"runs":runs,
                            "transfer_bytes":width,"operations":SAMPLES,"repetition":repetition,"mib_s":mib_s,"p99_us":p99_us});
                        writeln!(report, "{row}")?;
                    }
                }
                Ok(())
            })();
            combine_verification_and_cleanup(
                readings,
                windows_host::close_file(file).map_err(Into::into),
            )?;
        }
        report.sync_all()?;
        Ok(())
    })();
    combine_verification_and_cleanup(result, windows_host::close_file(report).map_err(Into::into))
}
