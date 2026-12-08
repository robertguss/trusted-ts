use std::os::fd::OwnedFd;

use super::super::peer::{Writer, poll_fd_opt, read};

const MAGIC: &[u8; 4] = b"TTSF";
const VERSION: u8 = 1;
const HEADER: usize = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    Call = 1,
    Cancel = 2,
    Ping = 3,
    Reply = 4,
    Error = 5,
    TooLarge = 6,
    StreamStart = 7,
    StreamChunk = 8,
    StreamDone = 9,
    Pong = 10,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum FrameError {
    Magic,
    Version,
    Kind,
    Reserved,
    ControlPayload,
    Eof,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Payload {
    Bytes(Vec<u8>),
    Oversized,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Frame {
    pub(super) kind: Kind,
    pub(super) id: u64,
    pub(super) payload: Payload,
}

enum State {
    Header {
        bytes: [u8; HEADER],
        used: usize,
    },
    Payload {
        kind: Kind,
        id: u64,
        remaining: usize,
        bytes: Vec<u8>,
    },
    Skip(usize),
}

struct Decoder {
    state: State,
    limit: usize,
}

pub(super) struct FramedReader {
    fd: OwnedFd,
    decoder: Decoder,
    chunk: Vec<u8>,
}

impl Kind {
    fn decode(byte: u8) -> Result<Self, FrameError> {
        match byte {
            1 => Ok(Self::Call),
            2 => Ok(Self::Cancel),
            3 => Ok(Self::Ping),
            4 => Ok(Self::Reply),
            5 => Ok(Self::Error),
            6 => Ok(Self::TooLarge),
            7 => Ok(Self::StreamStart),
            8 => Ok(Self::StreamChunk),
            9 => Ok(Self::StreamDone),
            10 => Ok(Self::Pong),
            _ => Err(FrameError::Kind),
        }
    }

    fn has_payload(self) -> bool {
        match self {
            Self::Call | Self::Reply | Self::Error | Self::StreamStart | Self::StreamChunk => true,
            Self::Cancel | Self::Ping | Self::TooLarge | Self::StreamDone | Self::Pong => false,
        }
    }
}

fn header(kind: Kind, id: u64, len: u32) -> [u8; HEADER] {
    let mut bytes = [0; HEADER];
    bytes[..4].copy_from_slice(MAGIC);
    bytes[4] = VERSION;
    bytes[5] = kind as u8;
    bytes[8..16].copy_from_slice(&id.to_be_bytes());
    bytes[16..].copy_from_slice(&len.to_be_bytes());
    bytes
}

pub(super) fn queue(writer: &mut Writer, kind: Kind, id: u64, payload: &[u8]) {
    let len = u32::try_from(payload.len()).expect("manifest line limit fits u32");
    writer.push_bytes(&header(kind, id, len));
    writer.push_bytes(payload);
}

impl State {
    fn header() -> Self {
        Self::Header {
            bytes: [0; HEADER],
            used: 0,
        }
    }
}

impl Decoder {
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    fn new(limit: usize) -> Self {
        Self {
            state: State::header(),
            limit,
        }
    }

    fn feed(&mut self, mut input: &[u8], frames: &mut Vec<Frame>) -> Result<(), FrameError> {
        while !input.is_empty() {
            match &mut self.state {
                State::Header { bytes, used } => {
                    let len = (HEADER - *used).min(input.len());
                    bytes[*used..*used + len].copy_from_slice(&input[..len]);
                    *used += len;
                    input = &input[len..];
                    self.check_header(frames)?;
                }
                State::Payload {
                    kind,
                    id,
                    remaining,
                    bytes,
                } => {
                    let len = (*remaining).min(input.len());
                    bytes.extend_from_slice(&input[..len]);
                    input = &input[len..];
                    *remaining -= len;
                    if *remaining == 0 {
                        frames.push(Frame {
                            kind: *kind,
                            id: *id,
                            payload: Payload::Bytes(std::mem::take(bytes)),
                        });
                        self.state = State::header();
                    }
                }
                State::Skip(remaining) => {
                    let len = (*remaining).min(input.len());
                    input = &input[len..];
                    *remaining -= len;
                    if *remaining == 0 {
                        self.state = State::header();
                    }
                }
            }
        }
        Ok(())
    }

    fn check_header(&mut self, frames: &mut Vec<Frame>) -> Result<(), FrameError> {
        let State::Header { bytes, used } = &self.state else {
            unreachable!("header is checked only in the header state");
        };
        if !MAGIC.starts_with(&bytes[..(*used).min(4)]) {
            return Err(FrameError::Magic);
        }
        if *used >= 5 && bytes[4] != VERSION {
            return Err(FrameError::Version);
        }
        if *used < HEADER {
            return Ok(());
        }
        let kind = Kind::decode(bytes[5])?;
        if bytes[6..8] != [0, 0] {
            return Err(FrameError::Reserved);
        }
        let id = u64::from_be_bytes(bytes[8..16].try_into().expect("header has eight ID bytes"));
        let len = u32::from_be_bytes(
            bytes[16..]
                .try_into()
                .expect("header has four length bytes"),
        ) as usize;
        if kind.has_payload() != (len != 0) {
            return Err(FrameError::ControlPayload);
        }
        self.state = if len > self.limit {
            frames.push(Frame {
                kind,
                id,
                payload: Payload::Oversized,
            });
            State::Skip(len)
        } else if len == 0 {
            frames.push(Frame {
                kind,
                id,
                payload: Payload::Bytes(Vec::new()),
            });
            State::header()
        } else {
            State::Payload {
                kind,
                id,
                remaining: len,
                bytes: Vec::new(),
            }
        };
        Ok(())
    }
}

impl FramedReader {
    #[cfg(any(target_os = "linux", target_os = "macos", test))]
    pub(super) fn new(fd: OwnedFd, limit: usize) -> Self {
        Self {
            fd,
            decoder: Decoder::new(limit),
            chunk: vec![0; 65_536],
        }
    }

    pub(super) fn poll_fd(&self) -> libc::pollfd {
        poll_fd_opt(Some(&self.fd), libc::POLLIN)
    }

    pub(super) fn pull(&mut self) -> (Vec<Frame>, Result<(), FrameError>) {
        let mut frames = Vec::new();
        let status = match read(&self.fd, &mut self.chunk) {
            Some(count) => self.decoder.feed(&self.chunk[..count], &mut frames),
            None => Err(FrameError::Eof),
        };
        (frames, status)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn splits_at_every_boundary_and_preserves_u64_ids() {
        let payload = br#"{"reply":"abc"}"#;
        let mut wire = header(Kind::Reply, u64::MAX, payload.len() as u32).to_vec();
        wire.extend_from_slice(payload);
        wire.extend_from_slice(&header(Kind::Pong, u64::MAX - 1, 0));
        for at in 0..=wire.len() {
            let mut decoder = Decoder::new(payload.len());
            let mut frames = Vec::new();
            decoder.feed(&wire[..at], &mut frames).unwrap();
            decoder.feed(&wire[at..], &mut frames).unwrap();
            assert_eq!(
                frames,
                [
                    Frame {
                        kind: Kind::Reply,
                        id: u64::MAX,
                        payload: Payload::Bytes(payload.to_vec())
                    },
                    Frame {
                        kind: Kind::Pong,
                        id: u64::MAX - 1,
                        payload: Payload::Bytes(vec![])
                    },
                ]
            );
        }
    }

    #[test]
    fn skips_oversized_payload_and_resynchronizes_at_the_next_header() {
        let mut decoder = Decoder::new(4);
        let mut frames = Vec::new();
        decoder
            .feed(&header(Kind::Reply, 1, 5), &mut frames)
            .unwrap();
        decoder.feed(b"TT", &mut frames).unwrap();
        let mut rest = b"SF?".to_vec();
        rest.extend_from_slice(&header(Kind::Reply, 2, 4));
        rest.extend_from_slice(b"null");
        decoder.feed(&rest, &mut frames).unwrap();
        assert_eq!(
            frames,
            [
                Frame {
                    kind: Kind::Reply,
                    id: 1,
                    payload: Payload::Oversized
                },
                Frame {
                    kind: Kind::Reply,
                    id: 2,
                    payload: Payload::Bytes(b"null".to_vec())
                },
            ]
        );
    }

    #[test]
    fn rejects_bad_magic_before_the_full_header_arrives() {
        assert_eq!(
            Decoder::new(16).feed(b"corrupt", &mut Vec::new()),
            Err(FrameError::Magic)
        );
    }

    #[test]
    fn rejects_bad_version_kind_reserved_and_control_length() {
        let valid = header(Kind::Pong, 1, 0);
        for (offset, byte, expected) in [
            (4, 2, FrameError::Version),
            (5, 0, FrameError::Kind),
            (6, 1, FrameError::Reserved),
            (7, 1, FrameError::Reserved),
            (19, 1, FrameError::ControlPayload),
        ] {
            let mut wire = valid;
            wire[offset] = byte;
            assert_eq!(Decoder::new(16).feed(&wire, &mut Vec::new()), Err(expected));
        }
    }

    #[test]
    fn reader_distinguishes_would_block_from_truncated_eof() {
        let (read_end, mut write_end) = UnixStream::pair().unwrap();
        read_end.set_nonblocking(true).unwrap();
        let mut reader = FramedReader::new(read_end.into(), 16);
        assert_eq!(reader.pull(), (vec![], Ok(())));
        let wire = header(Kind::Reply, 1, 4);
        write_end.write_all(&wire[..8]).unwrap();
        assert_eq!(reader.pull(), (vec![], Ok(())));
        write_end.write_all(&wire[8..]).unwrap();
        write_end.write_all(b"nu").unwrap();
        assert_eq!(reader.pull(), (vec![], Ok(())));
        drop(write_end);
        assert_eq!(reader.pull(), (vec![], Err(FrameError::Eof)));
    }
}
