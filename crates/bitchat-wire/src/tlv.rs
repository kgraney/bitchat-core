/// Unrecognized TLV entry preserved for forward-compatible round-tripping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownTlv {
    pub tag: u8,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlvLengthWidth {
    OneByte,
    TwoBytes,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlvStep<'a> {
    Entry { tag: u8, value: &'a [u8] },
    End,
    Malformed,
}

pub struct TlvReader<'a> {
    data: &'a [u8],
    offset: usize,
    width: TlvLengthWidth,
}

impl<'a> TlvReader<'a> {
    pub fn new(data: &'a [u8], width: TlvLengthWidth) -> Self {
        Self {
            data,
            offset: 0,
            width,
        }
    }

    pub fn next(&mut self, allow_trailing_header_remainder: bool) -> TlvStep<'a> {
        let header_len = match self.width {
            TlvLengthWidth::OneByte => 2,
            TlvLengthWidth::TwoBytes => 3,
        };
        let remaining = self.data.len().saturating_sub(self.offset);
        if remaining == 0 {
            return TlvStep::End;
        }
        if remaining < header_len {
            return if allow_trailing_header_remainder {
                self.offset = self.data.len();
                TlvStep::End
            } else {
                TlvStep::Malformed
            };
        }

        let tag = self.data[self.offset];
        let length: usize = match self.width {
            TlvLengthWidth::OneByte => {
                let l = self.data[self.offset + 1] as usize;
                self.offset += 2;
                l
            }
            TlvLengthWidth::TwoBytes => {
                let l =
                    u16::from_be_bytes([self.data[self.offset + 1], self.data[self.offset + 2]])
                        as usize;
                self.offset += 3;
                l
            }
        };

        let Some(end) = self.offset.checked_add(length) else {
            return TlvStep::Malformed;
        };
        if end > self.data.len() {
            return TlvStep::Malformed;
        }
        let value = &self.data[self.offset..end];
        self.offset = end;
        TlvStep::Entry { tag, value }
    }
}

pub struct TlvWriter {
    out: Vec<u8>,
    width: TlvLengthWidth,
}

impl TlvWriter {
    pub fn with_capacity(width: TlvLengthWidth, capacity: usize) -> Self {
        Self {
            out: Vec::with_capacity(capacity),
            width,
        }
    }

    pub fn push_raw_byte(&mut self, b: u8) {
        self.out.push(b);
    }

    pub fn append(&mut self, tag: u8, value: &[u8]) -> bool {
        match self.width {
            TlvLengthWidth::OneByte => {
                if value.len() > u8::MAX as usize {
                    return false;
                }
                self.out.push(tag);
                self.out.push(value.len() as u8);
            }
            TlvLengthWidth::TwoBytes => {
                if value.len() > u16::MAX as usize {
                    return false;
                }
                self.out.push(tag);
                self.out.extend_from_slice(&(value.len() as u16).to_be_bytes());
            }
        }
        self.out.extend_from_slice(value);
        true
    }

    pub fn append_four_byte_length(&mut self, tag: u8, value: &[u8]) -> bool {
        if value.len() > u32::MAX as usize {
            return false;
        }
        self.out.push(tag);
        self.out
            .extend_from_slice(&(value.len() as u32).to_be_bytes());
        self.out.extend_from_slice(value);
        true
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }
}
