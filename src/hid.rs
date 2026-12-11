//! CTAPHID packet codec. One 64-byte report is one packet.
//!
//! The broadcast channel (`0xffffffff`) carries only `INIT`. The response to
//! `INIT` is also on the broadcast channel and names the allocated channel.

pub const PACKET_LEN: usize = 64;
pub const BROADCAST: u32 = 0xffff_ffff;

pub const CMD_PING: u8 = 0x01;
pub const CMD_INIT: u8 = 0x06;
pub const CMD_WINK: u8 = 0x08;
pub const CMD_CBOR: u8 = 0x10;
pub const CMD_CANCEL: u8 = 0x11;
pub const CMD_KEEPALIVE: u8 = 0x3b;
pub const CMD_ERROR: u8 = 0x3f;

pub const ERR_INVALID_CMD: u8 = 0x01;
pub const ERR_INVALID_LEN: u8 = 0x03;
pub const ERR_INVALID_SEQ: u8 = 0x04;
pub const ERR_INVALID_CHANNEL: u8 = 0x0b;

const INIT_PAYLOAD: usize = 57;
const CONT_PAYLOAD: usize = 59;
const MAX_MESSAGE: usize = 4096;

const CAP_WINK: u8 = 0x01;
const CAP_CBOR: u8 = 0x04;
const CAP_NMSG: u8 = 0x08;

pub const KEEPALIVE_PROCESSING: u8 = 0x01;
pub const KEEPALIVE_UP_NEEDED: u8 = 0x02;

#[derive(Debug)]
struct Partial {
    cid: u32,
    cmd: u8,
    need: usize,
    next_seq: u8,
    buf: Vec<u8>,
}

pub enum Ingest {
    Ignore,
    Reply(Vec<[u8; PACKET_LEN]>),
    Cbor { cid: u32, data: Vec<u8> },
    Cancel { cid: u32 },
}

pub struct Session {
    channel: Option<u32>,
    partial: Option<Partial>,
}

impl Session {
    pub fn new() -> Self {
        Self {
            channel: None,
            partial: None,
        }
    }

    pub fn channel(&self) -> Option<u32> {
        self.channel
    }

    pub fn ingest(&mut self, report: &[u8]) -> Ingest {
        if report.len() < 5 {
            return Ingest::Ignore;
        }
        let cid = u32::from_be_bytes(report[0..4].try_into().expect("4 bytes"));
        let head = report[4];
        if head & 0x80 != 0 {
            self.begin(cid, head & 0x7f, report)
        } else {
            self.continue_msg(cid, head, report)
        }
    }

    fn begin(&mut self, cid: u32, cmd: u8, report: &[u8]) -> Ingest {
        self.partial = None;
        if cmd == CMD_CANCEL {
            if self.channel == Some(cid) {
                return Ingest::Cancel { cid };
            }
            return Ingest::Ignore;
        }
        if report.len() < 7 {
            return Ingest::Reply(self.error(cid, ERR_INVALID_LEN));
        }
        let total = u16::from_be_bytes(report[5..7].try_into().expect("2 bytes")) as usize;
        if total > MAX_MESSAGE {
            return Ingest::Reply(self.error(cid, ERR_INVALID_LEN));
        }
        if cid == BROADCAST && cmd != CMD_INIT {
            return Ingest::Reply(self.error(cid, ERR_INVALID_CHANNEL));
        }
        if cid != BROADCAST && self.channel != Some(cid) && cmd != CMD_INIT {
            return Ingest::Reply(self.error(cid, ERR_INVALID_CHANNEL));
        }
        let take = total.min(INIT_PAYLOAD).min(report.len().saturating_sub(7));
        let mut buf = Vec::with_capacity(total);
        buf.extend_from_slice(&report[7..7 + take]);
        if buf.len() >= total {
            buf.truncate(total);
            self.dispatch(cid, cmd, buf)
        } else {
            self.partial = Some(Partial {
                cid,
                cmd,
                need: total,
                next_seq: 0,
                buf,
            });
            Ingest::Ignore
        }
    }

    fn continue_msg(&mut self, cid: u32, seq: u8, report: &[u8]) -> Ingest {
        let Some(partial) = self.partial.as_mut() else {
            return Ingest::Ignore;
        };
        if partial.cid != cid || seq != partial.next_seq {
            self.partial = None;
            return Ingest::Reply(self.error(cid, ERR_INVALID_SEQ));
        }
        let remaining = partial.need - partial.buf.len();
        let take = remaining
            .min(CONT_PAYLOAD)
            .min(report.len().saturating_sub(5));
        partial.buf.extend_from_slice(&report[5..5 + take]);
        partial.next_seq = partial.next_seq.wrapping_add(1);
        if partial.buf.len() >= partial.need {
            let done = self.partial.take().expect("partial present");
            let mut buf = done.buf;
            buf.truncate(done.need);
            self.dispatch(done.cid, done.cmd, buf)
        } else {
            Ingest::Ignore
        }
    }

    fn dispatch(&mut self, cid: u32, cmd: u8, data: Vec<u8>) -> Ingest {
        match cmd {
            CMD_INIT => self.init(cid, &data),
            CMD_PING => Ingest::Reply(packets(self.reply_cid(cid), CMD_PING, &data)),
            CMD_WINK => {
                tracing::info!("wink");
                Ingest::Reply(packets(self.reply_cid(cid), CMD_WINK, &[]))
            }
            CMD_CBOR => {
                let Some(channel) = self.channel else {
                    return Ingest::Reply(self.error(cid, ERR_INVALID_CHANNEL));
                };
                if cid != channel {
                    return Ingest::Reply(self.error(cid, ERR_INVALID_CHANNEL));
                }
                if data.is_empty() {
                    return Ingest::Reply(self.error(cid, ERR_INVALID_LEN));
                }
                Ingest::Cbor { cid, data }
            }
            _ => Ingest::Reply(self.error(self.reply_cid(cid), ERR_INVALID_CMD)),
        }
    }

    fn init(&mut self, cid: u32, data: &[u8]) -> Ingest {
        if data.len() != 8 {
            return Ingest::Reply(self.error(cid, ERR_INVALID_LEN));
        }
        if cid == BROADCAST || self.channel.is_none() {
            self.channel = Some(allocate_channel());
        }
        let channel = self.channel.expect("channel allocated");
        let mut payload = [0u8; 17];
        payload[..8].copy_from_slice(data);
        payload[8..12].copy_from_slice(&channel.to_be_bytes());
        payload[12] = 2;
        payload[13] = 1;
        payload[14] = 0;
        payload[15] = 0;
        payload[16] = CAP_WINK | CAP_CBOR | CAP_NMSG;
        Ingest::Reply(packets(BROADCAST, CMD_INIT, &payload))
    }

    fn reply_cid(&self, request_cid: u32) -> u32 {
        if request_cid == BROADCAST {
            self.channel.unwrap_or(BROADCAST)
        } else {
            request_cid
        }
    }

    fn error(&self, cid: u32, code: u8) -> Vec<[u8; PACKET_LEN]> {
        packets(cid, CMD_ERROR, &[code])
    }
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

pub fn packets(cid: u32, cmd: u8, payload: &[u8]) -> Vec<[u8; PACKET_LEN]> {
    let mut out = Vec::new();
    let mut first = [0u8; PACKET_LEN];
    first[..4].copy_from_slice(&cid.to_be_bytes());
    first[4] = cmd | 0x80;
    let len = u16::try_from(payload.len()).expect("payload fits in u16");
    first[5..7].copy_from_slice(&len.to_be_bytes());
    let first_n = payload.len().min(INIT_PAYLOAD);
    first[7..7 + first_n].copy_from_slice(&payload[..first_n]);
    out.push(first);
    let mut offset = first_n;
    let mut seq = 0u8;
    while offset < payload.len() {
        let mut cont = [0u8; PACKET_LEN];
        cont[..4].copy_from_slice(&cid.to_be_bytes());
        cont[4] = seq;
        let n = (payload.len() - offset).min(CONT_PAYLOAD);
        cont[5..5 + n].copy_from_slice(&payload[offset..offset + n]);
        out.push(cont);
        offset += n;
        seq = seq.wrapping_add(1);
    }
    out
}

pub fn keepalive(cid: u32, status: u8) -> [u8; PACKET_LEN] {
    packets(cid, CMD_KEEPALIVE, &[status])[0]
}

pub fn is_cancel(report: &[u8], channel: u32) -> bool {
    if report.len() < 5 {
        return false;
    }
    let cid = u32::from_be_bytes(report[0..4].try_into().unwrap_or([0; 4]));
    cid == channel && report[4] == (CMD_CANCEL | 0x80)
}

fn allocate_channel() -> u32 {
    let mut bytes = [0u8; 4];
    getrandom::getrandom(&mut bytes).expect("random channel id");
    let cid = u32::from_be_bytes(bytes);
    if cid == 0 || cid == BROADCAST {
        1
    } else {
        cid
    }
}

/// Reassemble a sequence of packets the way a CTAP host does, for tests.
pub fn reassemble(packets: &[[u8; PACKET_LEN]]) -> (u32, u8, Vec<u8>) {
    assert!(!packets.is_empty());
    let cid = u32::from_be_bytes(packets[0][0..4].try_into().unwrap());
    let cmd = packets[0][4] & 0x7f;
    let total = u16::from_be_bytes(packets[0][5..7].try_into().unwrap()) as usize;
    let mut buf = Vec::new();
    buf.extend_from_slice(&packets[0][7..]);
    for packet in packets.iter().skip(1) {
        buf.extend_from_slice(&packet[5..]);
    }
    buf.truncate(total);
    (cid, cmd, buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_allocates_a_channel_and_pings_on_it() {
        let mut session = Session::new();
        let init = packets(BROADCAST, CMD_INIT, b"nonce!!!");
        let Ingest::Reply(reply) = session.ingest(&init[0]) else {
            panic!("init reply");
        };
        let (cid, cmd, payload) = reassemble(&reply);
        assert_eq!(cid, BROADCAST);
        assert_eq!(cmd, CMD_INIT);
        assert_eq!(&payload[..8], b"nonce!!!");
        let channel = u32::from_be_bytes(payload[8..12].try_into().unwrap());
        assert_eq!(session.channel(), Some(channel));
        assert_ne!(channel, 0);
        assert_ne!(channel, BROADCAST);
        assert_eq!(payload[16] & CAP_CBOR, CAP_CBOR);

        let ping = packets(channel, CMD_PING, b"abc");
        let Ingest::Reply(pong) = session.ingest(&ping[0]) else {
            panic!("pong");
        };
        let (cid, cmd, payload) = reassemble(&pong);
        assert_eq!(cid, channel);
        assert_eq!(cmd, CMD_PING);
        assert_eq!(payload, b"abc");
    }

    #[test]
    fn cbor_reassembles_across_packets() {
        let mut session = Session::new();
        let init = packets(BROADCAST, CMD_INIT, &[9u8; 8]);
        let _ = session.ingest(&init[0]);
        let channel = session.channel().unwrap();
        let message = vec![0x5au8; 80];
        let framed = packets(channel, CMD_CBOR, &message);
        assert!(framed.len() > 1);
        assert!(matches!(session.ingest(&framed[0]), Ingest::Ignore));
        let Ingest::Cbor { cid, data } = session.ingest(&framed[1]) else {
            panic!("expected a complete cbor message");
        };
        assert_eq!(cid, channel);
        assert_eq!(data, message);
    }

    #[test]
    fn broadcast_cbor_is_rejected() {
        let mut session = Session::new();
        let packet = packets(BROADCAST, CMD_CBOR, &[0x04]);
        let Ingest::Reply(reply) = session.ingest(&packet[0]) else {
            panic!("error reply");
        };
        let (_, cmd, payload) = reassemble(&reply);
        assert_eq!(cmd, CMD_ERROR);
        assert_eq!(payload, vec![ERR_INVALID_CHANNEL]);
    }
}
