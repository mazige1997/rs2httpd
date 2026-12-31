//! Chunked transfer decoder (port of src/http_chunked_decoder.c).

pub const HTTP_CHUNKED_MAX_SIZE_LINE: usize = 4096;
pub const HTTP_CHUNKED_MAX_TRAILER_SIZE: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChunkedState {
    Size,
    Extension,
    SizeLf,
    Data,
    DataCr,
    DataLf,
    TrailerStart,
    Trailer,
    TrailerLf,
    TrailerEndLf,
    Done,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecodeResult {
    Error,
    NeedMore,
    Done,
}

#[derive(Debug, Clone)]
pub struct ChunkedDecoder {
    pub state: ChunkedState,
    pub chunk_size: u64,
    pub chunk_remaining: u64,
    pub size_line_length: usize,
    pub trailer_size: usize,
    pub saw_size_digit: bool,
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedDecoder {
    pub fn new() -> Self {
        Self {
            state: ChunkedState::Size,
            chunk_size: 0,
            chunk_remaining: 0,
            size_line_length: 0,
            trailer_size: 0,
            saw_size_digit: false,
        }
    }
}

fn hex_value(ch: u8) -> i32 {
    match ch {
        b'0'..=b'9' => (ch - b'0') as i32,
        b'a'..=b'f' => (ch - b'a') as i32 + 10,
        b'A'..=b'F' => (ch - b'A') as i32 + 10,
        _ => -1,
    }
}

/// Feed bytes into the decoder, emitting decoded chunk data through `emit`
/// (returns 0 on success, negative on failure — like the C callback).
pub fn feed(
    decoder: &mut ChunkedDecoder,
    input: &[u8],
    emit: &mut dyn FnMut(&[u8]) -> i32,
) -> DecodeResult {
    let mut offset = 0usize;
    let input_len = input.len();

    if decoder.state == ChunkedState::Error {
        return DecodeResult::Error;
    }
    if decoder.state == ChunkedState::Done {
        return if input_len == 0 {
            DecodeResult::Done
        } else {
            decoder.state = ChunkedState::Error;
            DecodeResult::Error
        };
    }

    while offset < input_len {
        let ch = input[offset];
        match decoder.state {
            ChunkedState::Size => {
                decoder.size_line_length += 1;
                if decoder.size_line_length > HTTP_CHUNKED_MAX_SIZE_LINE {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                let digit = hex_value(ch);
                if digit >= 0 {
                    if decoder.chunk_size > (u64::MAX - digit as u64) / 16 {
                        decoder.state = ChunkedState::Error;
                        return DecodeResult::Error;
                    }
                    decoder.chunk_size = decoder.chunk_size * 16 + digit as u64;
                    decoder.saw_size_digit = true;
                    offset += 1;
                } else if ch == b';' && decoder.saw_size_digit {
                    decoder.state = ChunkedState::Extension;
                    offset += 1;
                } else if ch == b'\r' && decoder.saw_size_digit {
                    decoder.state = ChunkedState::SizeLf;
                    offset += 1;
                } else {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
            }
            ChunkedState::Extension => {
                decoder.size_line_length += 1;
                if decoder.size_line_length > HTTP_CHUNKED_MAX_SIZE_LINE {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                if ch == b'\r' {
                    decoder.state = ChunkedState::SizeLf;
                    offset += 1;
                } else if ch == b'\n' || (ch < 0x20 && ch != b'\t') || ch == 0x7f {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                } else {
                    offset += 1;
                }
            }
            ChunkedState::SizeLf => {
                if ch != b'\n' {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                offset += 1;
                decoder.chunk_remaining = decoder.chunk_size;
                decoder.state = if decoder.chunk_size == 0 {
                    ChunkedState::TrailerStart
                } else {
                    ChunkedState::Data
                };
            }
            ChunkedState::Data => {
                let available = input_len - offset;
                let emit_len = (decoder.chunk_remaining as usize).min(available);
                if emit_len > 0 && emit(&input[offset..offset + emit_len]) < 0 {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                offset += emit_len;
                decoder.chunk_remaining -= emit_len as u64;
                if decoder.chunk_remaining == 0 {
                    decoder.state = ChunkedState::DataCr;
                }
            }
            ChunkedState::DataCr => {
                if ch != b'\r' {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                decoder.state = ChunkedState::DataLf;
                offset += 1;
            }
            ChunkedState::DataLf => {
                if ch != b'\n' {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                decoder.state = ChunkedState::Size;
                decoder.chunk_size = 0;
                decoder.size_line_length = 0;
                decoder.saw_size_digit = false;
                offset += 1;
            }
            ChunkedState::TrailerStart => {
                decoder.trailer_size += 1;
                if decoder.trailer_size > HTTP_CHUNKED_MAX_TRAILER_SIZE {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                if ch == b'\r' {
                    decoder.state = ChunkedState::TrailerEndLf;
                    offset += 1;
                } else if ch == b'\n' {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                } else {
                    decoder.state = ChunkedState::Trailer;
                    offset += 1;
                }
            }
            ChunkedState::Trailer => {
                decoder.trailer_size += 1;
                if decoder.trailer_size > HTTP_CHUNKED_MAX_TRAILER_SIZE {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                if ch == b'\r' {
                    decoder.state = ChunkedState::TrailerLf;
                    offset += 1;
                } else if ch == b'\n' {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                } else {
                    offset += 1;
                }
            }
            ChunkedState::TrailerLf => {
                decoder.trailer_size += 1;
                if decoder.trailer_size > HTTP_CHUNKED_MAX_TRAILER_SIZE || ch != b'\n' {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                decoder.state = ChunkedState::TrailerStart;
                offset += 1;
            }
            ChunkedState::TrailerEndLf => {
                decoder.trailer_size += 1;
                if decoder.trailer_size > HTTP_CHUNKED_MAX_TRAILER_SIZE || ch != b'\n' {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                decoder.state = ChunkedState::Done;
                offset += 1;
                if offset != input_len {
                    decoder.state = ChunkedState::Error;
                    return DecodeResult::Error;
                }
                return DecodeResult::Done;
            }
            ChunkedState::Done | ChunkedState::Error => {
                decoder.state = ChunkedState::Error;
                return DecodeResult::Error;
            }
        }
    }

    if decoder.state == ChunkedState::Done {
        DecodeResult::Done
    } else {
        DecodeResult::NeedMore
    }
}

/// Called at EOF: only a Done state is a valid finish.
pub fn finish(decoder: &mut ChunkedDecoder) -> DecodeResult {
    if decoder.state == ChunkedState::Error {
        DecodeResult::Error
    } else if decoder.state == ChunkedState::Done {
        DecodeResult::Done
    } else {
        decoder.state = ChunkedState::Error;
        DecodeResult::Error
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(input: &[u8]) -> (DecodeResult, Vec<u8>) {
        let mut d = ChunkedDecoder::new();
        let mut out = Vec::new();
        let r = feed(&mut d, input, &mut |chunk| {
            out.extend_from_slice(chunk);
            0
        });
        (r, out)
    }

    #[test]
    fn single_chunk() {
        let (r, out) = collect(b"5\r\nhello\r\n0\r\n\r\n");
        assert_eq!(r, DecodeResult::Done);
        assert_eq!(out, b"hello");
    }

    #[test]
    fn extensions_and_multiple() {
        let (r, out) = collect(b"3;foo=bar\r\nabc\r\n2\r\nde\r\n0\r\n\r\n");
        assert_eq!(r, DecodeResult::Done);
        assert_eq!(out, b"abcde");
    }

    #[test]
    fn trailers_allowed() {
        let (r, out) = collect(b"2\r\nhi\r\n0\r\nX-Foo: bar\r\n\r\n");
        assert_eq!(r, DecodeResult::Done);
        assert_eq!(out, b"hi");
    }

    #[test]
    fn split_across_feeds() {
        let mut d = ChunkedDecoder::new();
        let mut out = Vec::new();
        let mut emit = |chunk: &[u8]| {
            out.extend_from_slice(chunk);
            0
        };
        assert_eq!(feed(&mut d, b"5\r\nhe", &mut emit), DecodeResult::NeedMore);
        assert_eq!(feed(&mut d, b"llo\r\n0\r\n\r", &mut emit), DecodeResult::NeedMore);
        assert_eq!(feed(&mut d, b"\n", &mut emit), DecodeResult::Done);
        assert_eq!(out, b"hello");
    }

    #[test]
    fn rejects_bad_size() {
        let (r, _) = collect(b"zz\r\nabc\r\n");
        assert_eq!(r, DecodeResult::Error);
    }

    #[test]
    fn rejects_trailing_data_after_done() {
        let mut d = ChunkedDecoder::new();
        let mut out = Vec::new();
        assert_eq!(
            feed(&mut d, b"0\r\n\r\nEXTRA", &mut |chunk: &[u8]| {
                out.extend_from_slice(chunk);
                0
            }),
            DecodeResult::Error
        );
    }
}
