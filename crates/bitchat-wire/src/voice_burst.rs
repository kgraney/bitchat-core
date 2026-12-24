use crate::error::WireError;

pub const VOICE_BURST_ID_SIZE: usize = 8;
pub const VOICE_BURST_HEADER_SIZE: usize = VOICE_BURST_ID_SIZE + 2 + 1;
pub const VOICE_BURST_GROUP_ID_SIZE: usize = 16;
pub const VOICE_BURST_MAX_FRAMES_PER_PACKET: usize = 8;
pub const VOICE_BURST_MAX_CONTENT_BYTES: usize = 210;
/// Maximum AAC frame payload bytes that still fit inside a 13-bit ADTS frame (`0x1FFF - 7`).
pub const VOICE_BURST_MAX_ADTS_PAYLOAD_BYTES: usize = 0x1FFF - 7;

const FLAG_DATA: u8 = 0x00;
const FLAG_START: u8 = 0x01;
const FLAG_END: u8 = 0x02;
const FLAG_CANCELED: u8 = 0x04;
const FLAG_GROUP_SCOPED: u8 = 0x80;
const FLAG_KIND_MASK: u8 = 0x7F;

/// Audio codec identifier carried in a live push-to-talk START packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VoiceBurstCodec {
    AacLc16kMono = 0x01,
}

impl VoiceBurstCodec {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::AacLc16kMono),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Payload variant of a `VoiceBurstPacket`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VoiceBurstKind {
    Start {
        codec: VoiceBurstCodec,
    },
    Frames {
        frames: Vec<Vec<u8>>,
    },
    End {
        total_data_packets: u16,
        duration_ms: u32,
    },
    Canceled,
}

/// One live push-to-talk voice burst packet shared across iOS and Android.
///
/// Wire layout:
/// `[burst_id: 8][sequence: u16 BE][flags: u8][group_id?: 16][payload...]`
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VoiceBurstPacket {
    pub burst_id: [u8; VOICE_BURST_ID_SIZE],
    pub sequence: u16,
    pub kind: VoiceBurstKind,
    pub group_id: Option<[u8; VOICE_BURST_GROUP_ID_SIZE]>,
}

impl VoiceBurstPacket {
    pub const fn header_size(has_group: bool) -> usize {
        if has_group {
            VOICE_BURST_HEADER_SIZE + VOICE_BURST_GROUP_ID_SIZE
        } else {
            VOICE_BURST_HEADER_SIZE
        }
    }

    pub fn validate(&self) -> Result<(), WireError> {
        if let VoiceBurstKind::Frames { ref frames } = self.kind {
            if frames.is_empty()
                || frames.len() > VOICE_BURST_MAX_FRAMES_PER_PACKET
                || frames
                    .iter()
                    .any(|f| f.is_empty() || f.len() > VOICE_BURST_MAX_ADTS_PAYLOAD_BYTES)
            {
                return Err(WireError::InvalidPayload("invalid voice burst frames"));
            }
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, WireError> {
        self.validate()?;
        let group_flag = if self.group_id.is_some() {
            FLAG_GROUP_SCOPED
        } else {
            0
        };
        let mut out = Vec::with_capacity(Self::header_size(self.group_id.is_some()) + 16);
        out.extend_from_slice(&self.burst_id);
        out.extend_from_slice(&self.sequence.to_be_bytes());
        match &self.kind {
            VoiceBurstKind::Start { codec } => {
                out.push(FLAG_START | group_flag);
                if let Some(gid) = &self.group_id {
                    out.extend_from_slice(gid);
                }
                out.push(codec.as_u8());
            }
            VoiceBurstKind::Frames { frames } => {
                out.push(FLAG_DATA | group_flag);
                if let Some(gid) = &self.group_id {
                    out.extend_from_slice(gid);
                }
                for frame in frames {
                    out.extend_from_slice(&(frame.len() as u16).to_be_bytes());
                    out.extend_from_slice(frame);
                }
            }
            VoiceBurstKind::End {
                total_data_packets,
                duration_ms,
            } => {
                out.push(FLAG_END | group_flag);
                if let Some(gid) = &self.group_id {
                    out.extend_from_slice(gid);
                }
                out.extend_from_slice(&total_data_packets.to_be_bytes());
                out.extend_from_slice(&duration_ms.to_be_bytes());
            }
            VoiceBurstKind::Canceled => {
                out.push(FLAG_CANCELED | group_flag);
                if let Some(gid) = &self.group_id {
                    out.extend_from_slice(gid);
                }
            }
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        if bytes.len() < VOICE_BURST_HEADER_SIZE {
            return Err(WireError::TruncatedFrame);
        }
        let mut burst_id = [0u8; VOICE_BURST_ID_SIZE];
        burst_id.copy_from_slice(&bytes[0..VOICE_BURST_ID_SIZE]);
        let sequence = u16::from_be_bytes([bytes[8], bytes[9]]);
        let flags = bytes[10];

        let (group_id, offset) = if (flags & FLAG_GROUP_SCOPED) != 0 {
            if bytes.len() < VOICE_BURST_HEADER_SIZE + VOICE_BURST_GROUP_ID_SIZE {
                return Err(WireError::TruncatedFrame);
            }
            let mut gid = [0u8; VOICE_BURST_GROUP_ID_SIZE];
            gid.copy_from_slice(
                &bytes
                    [VOICE_BURST_HEADER_SIZE..VOICE_BURST_HEADER_SIZE + VOICE_BURST_GROUP_ID_SIZE],
            );
            (
                Some(gid),
                VOICE_BURST_HEADER_SIZE + VOICE_BURST_GROUP_ID_SIZE,
            )
        } else {
            (None, VOICE_BURST_HEADER_SIZE)
        };

        let kind = match flags & FLAG_KIND_MASK {
            FLAG_START => {
                if bytes.len() - offset != 1 {
                    return Err(if offset >= bytes.len() {
                        WireError::TruncatedFrame
                    } else {
                        WireError::InvalidPayload("trailing bytes in voice burst START packet")
                    });
                }
                let codec = VoiceBurstCodec::from_u8(bytes[offset])
                    .ok_or(WireError::InvalidPayload("unknown voice burst codec"))?;
                VoiceBurstKind::Start { codec }
            }
            FLAG_END => {
                if bytes.len() - offset != 6 {
                    return Err(if bytes.len() - offset < 6 {
                        WireError::TruncatedFrame
                    } else {
                        WireError::InvalidPayload("trailing bytes in voice burst END packet")
                    });
                }
                let total_data_packets = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
                let duration_ms = u32::from_be_bytes([
                    bytes[offset + 2],
                    bytes[offset + 3],
                    bytes[offset + 4],
                    bytes[offset + 5],
                ]);
                VoiceBurstKind::End {
                    total_data_packets,
                    duration_ms,
                }
            }
            FLAG_CANCELED => {
                if offset != bytes.len() {
                    return Err(WireError::InvalidPayload(
                        "trailing bytes in voice burst CANCELED packet",
                    ));
                }
                VoiceBurstKind::Canceled
            }
            FLAG_DATA => {
                let mut frames = Vec::new();
                let mut cursor = offset;
                while cursor < bytes.len() {
                    if bytes.len() - cursor < 2 || frames.len() >= VOICE_BURST_MAX_FRAMES_PER_PACKET
                    {
                        return Err(WireError::InvalidPayload(
                            "malformed voice burst frame list",
                        ));
                    }
                    let len = u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]) as usize;
                    cursor += 2;
                    if len == 0
                        || len > VOICE_BURST_MAX_ADTS_PAYLOAD_BYTES
                        || bytes.len() - cursor < len
                    {
                        return Err(WireError::InvalidPayload(
                            "invalid voice burst frame length",
                        ));
                    }
                    frames.push(bytes[cursor..cursor + len].to_vec());
                    cursor += len;
                }
                if frames.is_empty() {
                    return Err(WireError::InvalidPayload("empty voice burst data packet"));
                }
                VoiceBurstKind::Frames { frames }
            }
            _ => return Err(WireError::InvalidPayload("unknown voice burst flags")),
        };

        let pkt = Self {
            burst_id,
            sequence,
            kind,
            group_id,
        };
        pkt.validate()?;
        Ok(pkt)
    }
}

/// Greedy voice-burst frame packetizer constrained to a per-packet byte budget so each
/// Noise-wrapped frame avoids BLE fragmentation.
pub struct VoiceBurstPacketizer {
    burst_id: [u8; VOICE_BURST_ID_SIZE],
    budget: usize,
    group_id: Option<[u8; VOICE_BURST_GROUP_ID_SIZE]>,
    header_size: usize,
    pending_frames: Vec<Vec<u8>>,
    pending_size: usize,
    next_sequence: u16,
    data_packet_count: u16,
    dropped_frame_count: u64,
}

impl VoiceBurstPacketizer {
    pub fn new(
        burst_id: [u8; VOICE_BURST_ID_SIZE],
        budget: usize,
        group_id: Option<[u8; VOICE_BURST_GROUP_ID_SIZE]>,
    ) -> Self {
        let header_size = VoiceBurstPacket::header_size(group_id.is_some());
        Self {
            burst_id,
            budget,
            group_id,
            header_size,
            pending_frames: Vec::new(),
            pending_size: 0,
            next_sequence: 1,
            data_packet_count: 0,
            dropped_frame_count: 0,
        }
    }

    pub fn next_sequence(&self) -> u16 {
        self.next_sequence
    }

    pub fn data_packet_count(&self) -> u16 {
        self.data_packet_count
    }

    pub fn dropped_frame_count(&self) -> u64 {
        self.dropped_frame_count
    }

    pub fn add_frame(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        let frame_cost = 2usize.saturating_add(frame.len());
        if frame.is_empty()
            || frame.len() > VOICE_BURST_MAX_ADTS_PAYLOAD_BYTES
            || self.header_size.saturating_add(frame_cost) > self.budget
        {
            self.dropped_frame_count = self.dropped_frame_count.saturating_add(1);
            return Vec::new();
        }
        let mut output = Vec::new();
        if !self.pending_frames.is_empty()
            && (self
                .header_size
                .saturating_add(self.pending_size)
                .saturating_add(frame_cost)
                > self.budget
                || self.pending_frames.len() >= VOICE_BURST_MAX_FRAMES_PER_PACKET)
        {
            output.extend(self.flush());
        }
        self.pending_frames.push(frame.to_vec());
        self.pending_size = self.pending_size.saturating_add(frame_cost);
        output
    }

    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        if self.pending_frames.is_empty() {
            return Vec::new();
        }
        let frames = std::mem::take(&mut self.pending_frames);
        self.pending_size = 0;
        let pkt = VoiceBurstPacket {
            burst_id: self.burst_id,
            sequence: self.next_sequence,
            kind: VoiceBurstKind::Frames { frames },
            group_id: self.group_id,
        };
        let Ok(encoded) = pkt.encode() else {
            return Vec::new();
        };
        self.next_sequence = self.next_sequence.wrapping_add(1);
        self.data_packet_count = self.data_packet_count.saturating_add(1);
        vec![encoded]
    }
}

/// Prepends a 7-byte ADTS header for an AAC-LC / 16 kHz / mono raw access unit.
pub fn adts_frame_aac_16k_mono(payload: &[u8]) -> Result<Vec<u8>, WireError> {
    let frame_length = payload
        .len()
        .checked_add(7)
        .ok_or(WireError::InvalidPayload("AAC frame overflow"))?;
    if frame_length > 0x1FFF {
        return Err(WireError::InvalidPayload("AAC frame too large for ADTS"));
    }
    let mut out = Vec::with_capacity(frame_length);
    out.push(0xFF);
    out.push(0xF1);
    out.push(0x60); // AAC-LC, 16 kHz frequency index (8), mono high bit
    out.push(0x40 | (((frame_length >> 11) & 0x03) as u8));
    out.push(((frame_length >> 3) & 0xFF) as u8);
    out.push((((frame_length & 0x07) << 5) as u8) | 0x1F);
    out.push(0xFC);
    out.extend_from_slice(payload);
    Ok(out)
}

#[cfg(test)]
mod strict_length_tests {
    use super::*;

    #[test]
    fn start_end_and_canceled_reject_trailing_bytes() {
        let start = VoiceBurstPacket {
            burst_id: [1u8; 8],
            sequence: 0,
            kind: VoiceBurstKind::Start {
                codec: VoiceBurstCodec::AacLc16kMono,
            },
            group_id: None,
        }
        .encode()
        .unwrap();
        assert!(VoiceBurstPacket::decode(&start).is_ok());
        let mut start_extra = start.clone();
        start_extra.push(0x00);
        assert!(VoiceBurstPacket::decode(&start_extra).is_err());

        let end = VoiceBurstPacket {
            burst_id: [2u8; 8],
            sequence: 5,
            kind: VoiceBurstKind::End {
                total_data_packets: 4,
                duration_ms: 800,
            },
            group_id: Some([0xAB; 16]),
        }
        .encode()
        .unwrap();
        assert!(VoiceBurstPacket::decode(&end).is_ok());
        let mut end_extra = end.clone();
        end_extra.push(0xFF);
        assert!(VoiceBurstPacket::decode(&end_extra).is_err());

        let canceled = VoiceBurstPacket {
            burst_id: [3u8; 8],
            sequence: 1,
            kind: VoiceBurstKind::Canceled,
            group_id: None,
        }
        .encode()
        .unwrap();
        assert!(VoiceBurstPacket::decode(&canceled).is_ok());
        let mut canceled_extra = canceled.clone();
        canceled_extra.push(0x01);
        assert!(VoiceBurstPacket::decode(&canceled_extra).is_err());
    }
}
