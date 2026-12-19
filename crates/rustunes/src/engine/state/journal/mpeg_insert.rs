//! The read-only check that an MP3 source is new to the phone, shared by
//! planning and insert batches.
use super::*;
use crate::{
    engine::planning::source_collection::mp3::preparation::PreparedSource,
    engine::state::audio_index::{DeviceAudioIndex, OtherCodec},
};

fn known_distinct_owned(
    index: &DeviceAudioIndex,
    track: u64,
    bindings: &[Binding],
    source: &music_protocol::media::fingerprint::TransferredSource,
) -> bool {
    bindings.iter().any(|binding| {
        binding.content.track_pid == track
            && binding.content.source.audio.mpeg().is_some()
            && index.matches_transferred_source(
                track,
                &binding.content.path,
                &binding.content.source,
            )
            && binding.content.source.audio.sha256 != source.audio.sha256
    })
}

/// Shared read-only duplicate/identity check for planning and fresh preparation.
/// The device index records no MPEG frame digest, so a layout-only unowned
/// row cannot establish distinct encoded audio.
pub(crate) fn ensure_new_source(
    source: &PreparedSource,
    index: &DeviceAudioIndex,
    bindings: &[Binding],
) -> Result<()> {
    ensure!(
        !bindings
            .iter()
            .any(|b| b.content.source.audio.sha256 == source.identity().audio.sha256),
        "MPEG encoded audio is already owned; preserve the existing binding"
    );
    ensure!(
        !index
            .tracks()
            .values()
            .any(|r| r.fingerprint.full_file_sha256 == source.identity().full_file_sha256),
        "MPEG bytes already occur in the complete index"
    );
    let mpeg = source.identity().audio.mpeg();
    for row in index.other_audio().values() {
        ensure!(
            row.full_file_sha256 != source.identity().full_file_sha256,
            "MPEG source already exists on the phone; the existing track is kept"
        );
        // Every other format's index identity covers its coded payload.
        let (
            OtherCodec::Mpeg1Layer3 {
                sample_rate,
                channels,
                frame_count,
                audio_bytes,
                ..
            },
            Some(mpeg),
        ) = (&row.codec, mpeg)
        else {
            if let OtherCodec::Encoded(encoded) = &row.codec {
                ensure!(
                    encoded.sha256() != source.identity().audio.sha256,
                    "the source's audio already exists on the phone; the existing track is kept"
                );
            }
            continue;
        };
        // Different files with matching CBR (sample_rate, channels, frame_count,
        // audio_bytes) are routinely distinct songs; full_file_sha256 above and
        // owned audio sha256 bindings already prevent exact duplicates.
        let _ = (sample_rate, channels, frame_count, audio_bytes, mpeg);
    }
    Ok(())
}
