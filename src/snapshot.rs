//! Video snapshot via ffmpeg (port of src/snapshot.c).
//! Captures I-frames from the stream, converts to JPEG via ffmpeg on demand.

use crate::connection::Connection;
use crate::utils::{get_time_ms, logger, LogLevel};
use std::io::Write;
use std::process::{Command, Stdio};

pub const SNAPSHOT_I_FRAME_BUFFER_SIZE: usize = 256 * 1024;

/// Snapshot context (snapshot_context_t).
#[derive(Default)]
pub struct Snapshot {
    /// I-frame accumulation buffer
    pub iframe_buf: Vec<u8>,
    pub last_iframe_ms: i64,
    pub capture_requested: bool,
    /// The completed JPEG, when ready
    pub jpeg: Option<Vec<u8>>,
}

impl Snapshot {
    pub fn active(&self) -> bool {
        self.capture_requested
    }

    /// Begin capture.
    pub fn start(&mut self) {
        self.iframe_buf.clear();
        self.capture_requested = true;
        self.jpeg = None;
        self.last_iframe_ms = get_time_ms();
    }
}

/// Start a snapshot capture (snapshot_context_start).
#[allow(dead_code)]
pub fn snapshot_start(conn: &mut Connection) {
    conn.stream.snapshot.start();
}

/// Process a packet for snapshot capture (snapshot_process_packet).
/// Returns bytes "delivered" (0 for snapshot mode).
pub fn snapshot_process_packet(snapshot: &mut Snapshot, payload: &[u8], conn: &mut Connection) -> i64 {
    // Detect a video I-frame start by scanning TS packets for a keyframe
    // (PES header with random access flag) and accumulate until the next one.
    if payload.len() >= 188 && payload[0] == 0x47 {
        // Scan packets for an I-frame start
        let mut found_iframe = false;
        let packets = payload.len() / 188;
        for i in 0..packets {
            let pkt = &payload[i * 188..(i + 1) * 188];
            // PUSI set?
            if pkt[1] & 0x40 != 0 {
                // PES start: check for video stream and random access flag
                let afc = (pkt[3] >> 4) & 0x3;
                let mut offset = 4usize;
                if afc & 0x2 != 0 {
                    let af_len = pkt[4] as usize;
                    offset += 1 + af_len;
                }
                if afc & 0x1 == 0 || offset + 3 > 188 {
                    continue;
                }
                if pkt[offset] == 0x00 && pkt[offset + 1] == 0x00 && pkt[offset + 2] == 0x01 {
                    let stream_id = pkt[offset + 3];
                    if (0xE0..=0xEF).contains(&stream_id) && offset + 9 <= 188 {
                        // Video PES: flags at offset+7, header length at offset+8
                        let flags = pkt[offset + 7];
                        if flags & 0x40 != 0 {
                            // Random access (I-frame start)
                            found_iframe = true;
                        }
                    }
                }
            }
        }

        if found_iframe && !snapshot.iframe_buf.is_empty() {
            // A new I-frame begins: finish the previous one
            finalize_iframe(snapshot, conn);
            snapshot.iframe_buf.clear();
        }

        // Accumulate
        if snapshot.iframe_buf.len() + payload.len() <= SNAPSHOT_I_FRAME_BUFFER_SIZE {
            snapshot.iframe_buf.extend_from_slice(payload);
        } else if !found_iframe {
            // Too large: give up on this frame
            snapshot.iframe_buf.clear();
        }
        if found_iframe && snapshot.iframe_buf.is_empty() {
            snapshot.iframe_buf.extend_from_slice(payload);
        }
    }

    0
}

/// Convert the accumulated I-frame to JPEG via ffmpeg.
fn finalize_iframe(snapshot: &mut Snapshot, conn: &mut Connection) {
    let cfg = crate::config::config();
    let ffmpeg = cfg.ffmpeg_path.clone().unwrap_or_else(|| "ffmpeg".to_string());
    let args = cfg.ffmpeg_args.clone().unwrap_or_else(|| "-hwaccel none".to_string());

    let input = &snapshot.iframe_buf;
    if input.is_empty() {
        return;
    }

    // ffmpeg reads the TS segment from stdin and emits one JPEG frame
    let mut child = match Command::new(&ffmpeg)
        .args(args.split_whitespace())
        .args(["-i", "pipe:0", "-frames:v", "1", "-f", "image2", "-c:v", "mjpeg", "pipe:1"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            logger(LogLevel::Error, &format!("Snapshot: failed to start ffmpeg: {e}"));
            return;
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input);
    }
    match child.wait_with_output() {
        Ok(out) => {
            if !out.stdout.is_empty() {
                snapshot.jpeg = Some(out.stdout);
                snapshot.capture_requested = false;
                // Headers + body are sent by the stream layer now
                send_snapshot_response(conn, snapshot);
            }
        }
        Err(e) => {
            logger(LogLevel::Error, &format!("Snapshot: ffmpeg failed: {e}"));
        }
    }
}

/// Send the completed JPEG as the HTTP response (snapshot_finish).
pub fn send_snapshot_response(conn: &mut Connection, snapshot: &mut Snapshot) {
    let Some(jpeg) = snapshot.jpeg.take() else {
        return;
    };
    let extra = format!(
        "Content-Length: {}\r\nCache-Control: no-store\r\nContent-Disposition: inline\r\n",
        jpeg.len()
    );
    crate::http::send_http_headers(
        conn,
        crate::http::HttpStatus::Ok200,
        Some("image/jpeg"),
        Some(&extra),
    );
    let _ = conn.queue_output(Some(&jpeg));
    crate::worker::notify_write(conn.id);
    conn.begin_drain_close();
}
