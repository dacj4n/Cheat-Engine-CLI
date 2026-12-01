//! Typed value parsing, encoding, decoding, and size validation.

use anyhow::{bail, Context, Result};
use std::str::FromStr;

use crate::engine::scan::types::ValueType;

/// Requested display base for decoded scalar values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueRadix {
    Auto,
    Dec,
    Hex,
    Oct,
    Bin,
}

impl FromStr for ValueRadix {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "dec" | "decimal" | "10" => Ok(Self::Dec),
            "hex" | "hexadecimal" | "16" => Ok(Self::Hex),
            "oct" | "octal" | "8" => Ok(Self::Oct),
            "bin" | "binary" | "2" => Ok(Self::Bin),
            _ => bail!("Invalid radix '{value}'; expected auto, dec, hex, oct, or bin"),
        }
    }
}

impl std::fmt::Display for ValueRadix {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Auto => "auto",
            Self::Dec => "dec",
            Self::Hex => "hex",
            Self::Oct => "oct",
            Self::Bin => "bin",
        })
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ValueCodec {
    pointer_width: usize,
}

impl ValueCodec {
    pub fn new(is_64bit: bool) -> Self {
        Self {
            pointer_width: if is_64bit { 8 } else { 4 },
        }
    }

    pub fn pointer_width(self) -> usize {
        self.pointer_width
    }

    pub fn read_size(self, value_type: ValueType, count: usize) -> Result<usize> {
        let fixed_size = value_type.size(self.pointer_width == 8);
        if fixed_size != 0 {
            return Ok(fixed_size);
        }
        if count == 0 {
            bail!("Read count must be greater than zero for {value_type}");
        }
        match value_type {
            ValueType::UnicodeString => count
                .checked_mul(2)
                .context("UTF-16 read size exceeds the addressable range"),
            ValueType::Bytes | ValueType::String => Ok(count),
            _ => unreachable!("fixed-width type returned zero size"),
        }
    }

    pub fn encode(self, value: &str, value_type: ValueType) -> Result<Vec<u8>> {
        match value_type {
            ValueType::I8 => Ok(i8::try_from(parse_signed(value)?)?.to_le_bytes().to_vec()),
            ValueType::U8 => Ok(u8::try_from(parse_unsigned(value)?)?.to_le_bytes().to_vec()),
            ValueType::I16 => Ok(i16::try_from(parse_signed(value)?)?.to_le_bytes().to_vec()),
            ValueType::U16 => Ok(u16::try_from(parse_unsigned(value)?)?
                .to_le_bytes()
                .to_vec()),
            ValueType::I32 => Ok(i32::try_from(parse_signed(value)?)?.to_le_bytes().to_vec()),
            ValueType::U32 => Ok(u32::try_from(parse_unsigned(value)?)?
                .to_le_bytes()
                .to_vec()),
            ValueType::I64 => Ok(i64::try_from(parse_signed(value)?)?.to_le_bytes().to_vec()),
            ValueType::U64 => Ok(u64::try_from(parse_unsigned(value)?)?
                .to_le_bytes()
                .to_vec()),
            ValueType::F32 => Ok(value
                .parse::<f32>()
                .context("Invalid f32 value")?
                .to_le_bytes()
                .to_vec()),
            ValueType::F64 => Ok(value
                .parse::<f64>()
                .context("Invalid f64 value")?
                .to_le_bytes()
                .to_vec()),
            ValueType::Ptr => {
                let pointer = parse_unsigned(value)?;
                if self.pointer_width == 8 {
                    Ok(u64::try_from(pointer)?.to_le_bytes().to_vec())
                } else {
                    Ok(u32::try_from(pointer)?.to_le_bytes().to_vec())
                }
            }
            ValueType::Bytes => parse_bytes(value),
            ValueType::String => {
                let mut bytes = value.as_bytes().to_vec();
                bytes.push(0);
                Ok(bytes)
            }
            ValueType::UnicodeString => {
                let mut bytes = Vec::with_capacity(value.len().saturating_mul(2).saturating_add(2));
                for character in value.encode_utf16() {
                    bytes.extend_from_slice(&character.to_le_bytes());
                }
                bytes.extend_from_slice(&[0, 0]);
                Ok(bytes)
            }
        }
    }

    pub fn decode(self, bytes: &[u8], value_type: ValueType) -> Result<String> {
        self.decode_with_radix(bytes, value_type, ValueRadix::Auto)
    }

    pub fn decode_with_radix(
        self,
        bytes: &[u8],
        value_type: ValueType,
        radix: ValueRadix,
    ) -> Result<String> {
        if radix != ValueRadix::Auto {
            if let Some((raw, bits, signed)) = integer_bits(bytes, value_type, self.pointer_width) {
                return Ok(match radix {
                    ValueRadix::Dec => {
                        if signed {
                            format_signed(raw, bits)
                        } else {
                            raw.to_string()
                        }
                    }
                    ValueRadix::Hex => format_radix(raw, bits, 16, "0x"),
                    ValueRadix::Oct => format_radix(raw, bits, 8, "0o"),
                    ValueRadix::Bin => format_radix(raw, bits, 2, "0b"),
                    ValueRadix::Auto => unreachable!(),
                });
            }
            if let Some((raw, bits)) = float_bits(bytes, value_type) {
                return Ok(match radix {
                    ValueRadix::Dec => self.decode(bytes, value_type)?,
                    ValueRadix::Hex => format_radix(raw, bits, 16, "0x"),
                    ValueRadix::Oct => format_radix(raw, bits, 8, "0o"),
                    ValueRadix::Bin => format_radix(raw, bits, 2, "0b"),
                    ValueRadix::Auto => unreachable!(),
                });
            }
        }
        match value_type {
            ValueType::I8 => Ok(read_array::<1>(bytes).map(i8::from_le_bytes)?.to_string()),
            ValueType::U8 => Ok(read_array::<1>(bytes).map(u8::from_le_bytes)?.to_string()),
            ValueType::I16 => Ok(read_array::<2>(bytes).map(i16::from_le_bytes)?.to_string()),
            ValueType::U16 => Ok(read_array::<2>(bytes).map(u16::from_le_bytes)?.to_string()),
            ValueType::I32 => Ok(read_array::<4>(bytes).map(i32::from_le_bytes)?.to_string()),
            ValueType::U32 => Ok(read_array::<4>(bytes).map(u32::from_le_bytes)?.to_string()),
            ValueType::I64 => Ok(read_array::<8>(bytes).map(i64::from_le_bytes)?.to_string()),
            ValueType::U64 => Ok(read_array::<8>(bytes).map(u64::from_le_bytes)?.to_string()),
            ValueType::F32 => Ok(format!(
                "{:.6}",
                read_array::<4>(bytes).map(f32::from_le_bytes)?
            )),
            ValueType::F64 => Ok(format!(
                "{:.6}",
                read_array::<8>(bytes).map(f64::from_le_bytes)?
            )),
            ValueType::Ptr if self.pointer_width == 8 => Ok(format!(
                "0x{:X}",
                read_array::<8>(bytes).map(u64::from_le_bytes)?
            )),
            ValueType::Ptr => Ok(format!(
                "0x{:X}",
                read_array::<4>(bytes).map(u32::from_le_bytes)?
            )),
            ValueType::Bytes => Ok(format_hex(bytes)),
            ValueType::String => {
                let end = bytes
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(bytes.len());
                Ok(String::from_utf8_lossy(&bytes[..end]).into_owned())
            }
            ValueType::UnicodeString => {
                if !bytes.len().is_multiple_of(2) {
                    bail!("UTF-16 byte length must be even");
                }
                let units: Vec<u16> = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                    .take_while(|unit| *unit != 0)
                    .collect();
                String::from_utf16(&units).context("Invalid UTF-16 value")
            }
        }
    }
}

fn integer_bits(
    bytes: &[u8],
    value_type: ValueType,
    pointer_width: usize,
) -> Option<(u128, u32, bool)> {
    let (size, signed) = match value_type {
        ValueType::I8 => (1, true),
        ValueType::U8 => (1, false),
        ValueType::I16 => (2, true),
        ValueType::U16 => (2, false),
        ValueType::I32 => (4, true),
        ValueType::U32 => (4, false),
        ValueType::I64 => (8, true),
        ValueType::U64 => (8, false),
        ValueType::Ptr => (pointer_width, false),
        _ => return None,
    };
    let raw = bytes
        .get(..size)?
        .iter()
        .enumerate()
        .fold(0u128, |value, (index, byte)| {
            value | (u128::from(*byte) << (index * 8))
        });
    Some((raw, u32::try_from(size * 8).ok()?, signed))
}

fn float_bits(bytes: &[u8], value_type: ValueType) -> Option<(u128, u32)> {
    let size = match value_type {
        ValueType::F32 => 4,
        ValueType::F64 => 8,
        _ => return None,
    };
    let raw = bytes
        .get(..size)?
        .iter()
        .enumerate()
        .fold(0u128, |value, (index, byte)| {
            value | (u128::from(*byte) << (index * 8))
        });
    Some((raw, u32::try_from(size * 8).ok()?))
}

fn format_signed(raw: u128, bits: u32) -> String {
    let sign_bit = 1u128 << (bits - 1);
    if raw & sign_bit == 0 {
        raw.to_string()
    } else {
        let magnitude = ((!raw).wrapping_add(1)) & ((1u128 << bits) - 1);
        format!("-{magnitude}")
    }
}

fn format_radix(raw: u128, bits: u32, radix: u32, prefix: &str) -> String {
    let width = match radix {
        16 => usize::try_from(bits.div_ceil(4)).unwrap_or(0),
        8 => usize::try_from(bits.div_ceil(3)).unwrap_or(0),
        2 => usize::try_from(bits).unwrap_or(0),
        _ => 0,
    };
    let digits = match radix {
        16 => format!("{raw:0width$X}"),
        8 => format!("{raw:0width$o}"),
        2 => format!("{raw:0width$b}"),
        _ => raw.to_string(),
    };
    format!("{prefix}{digits}")
}

pub fn format_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn parse_signed(value: &str) -> Result<i128> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("-0x")
        .or_else(|| value.strip_prefix("-0X"))
    {
        let magnitude =
            i128::from_str_radix(hex, 16).context("Invalid signed hexadecimal value")?;
        magnitude
            .checked_neg()
            .context("Signed hexadecimal value is out of range")
    } else if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        i128::from_str_radix(hex, 16).context("Invalid signed hexadecimal value")
    } else {
        value.parse().context("Invalid signed integer value")
    }
}

fn parse_unsigned(value: &str) -> Result<u128> {
    let value = value.trim();
    if value.starts_with('-') {
        bail!("Unsigned value cannot be negative");
    }
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16).context("Invalid unsigned hexadecimal value")
    } else {
        value.parse().context("Invalid unsigned integer value")
    }
}

fn parse_bytes(value: &str) -> Result<Vec<u8>> {
    let compact: String = value
        .chars()
        .filter(|character| !character.is_whitespace() && *character != ',')
        .collect();
    if compact.is_empty() {
        bail!("Byte value cannot be empty");
    }
    if !compact.len().is_multiple_of(2) {
        bail!("Byte value must contain an even number of hexadecimal digits");
    }
    (0..compact.len())
        .step_by(2)
        .map(|offset| {
            u8::from_str_radix(&compact[offset..offset + 2], 16)
                .with_context(|| format!("Invalid hex byte at position {offset}"))
        })
        .collect()
}

fn read_array<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes
        .get(..N)
        .context(format!("Expected {N} bytes, got {}", bytes.len()))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Expected {N} bytes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integer_ranges_and_hex_are_checked() {
        let codec = ValueCodec::new(true);
        assert_eq!(
            codec.encode("-0x10", ValueType::I32).unwrap(),
            (-16i32).to_le_bytes()
        );
        assert!(codec.encode("256", ValueType::U8).is_err());
        assert!(codec.encode("-1", ValueType::U32).is_err());
    }

    #[test]
    fn pointer_width_rejects_truncation() {
        assert!(ValueCodec::new(false)
            .encode("0x100000000", ValueType::Ptr)
            .is_err());
        assert_eq!(
            ValueCodec::new(true)
                .encode("0x100000000", ValueType::Ptr)
                .unwrap()
                .len(),
            8
        );
    }

    #[test]
    fn explicit_radix_formats_integer_bit_patterns() {
        let codec = ValueCodec::new(true);
        let bytes = (-16i32).to_le_bytes();
        assert_eq!(
            codec
                .decode_with_radix(&bytes, ValueType::I32, ValueRadix::Auto)
                .unwrap(),
            "-16"
        );
        assert_eq!(
            codec
                .decode_with_radix(&bytes, ValueType::I32, ValueRadix::Dec)
                .unwrap(),
            "-16"
        );
        assert_eq!(
            codec
                .decode_with_radix(&bytes, ValueType::I32, ValueRadix::Hex)
                .unwrap(),
            "0xFFFFFFF0"
        );
        assert_eq!(
            codec
                .decode_with_radix(&bytes, ValueType::I32, ValueRadix::Bin)
                .unwrap(),
            "0b11111111111111111111111111110000"
        );
    }

    #[test]
    fn integer_and_byte_codecs_round_trip_many_deterministic_inputs() {
        let codec = ValueCodec::new(true);
        let mut state = 0xA5A5_5A5A_1234_5678u64;
        let mut bytes = Vec::with_capacity(4096);

        for _ in 0..10_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            let signed = state as i64;
            let encoded = codec.encode(&signed.to_string(), ValueType::I64).unwrap();
            assert_eq!(
                codec.decode(&encoded, ValueType::I64).unwrap(),
                signed.to_string()
            );

            let encoded = codec.encode(&state.to_string(), ValueType::U64).unwrap();
            assert_eq!(
                codec.decode(&encoded, ValueType::U64).unwrap(),
                state.to_string()
            );
            bytes.push((state >> 32) as u8);
        }

        let hex = format_hex(&bytes);
        let encoded = codec.encode(&hex, ValueType::Bytes).unwrap();
        assert_eq!(encoded, bytes);
        assert_eq!(codec.decode(&encoded, ValueType::Bytes).unwrap(), hex);
    }

    #[test]
    fn text_and_bytes_round_trip() {
        let codec = ValueCodec::new(true);
        assert_eq!(
            codec.encode("DE AD BE EF", ValueType::Bytes).unwrap(),
            [0xDE, 0xAD, 0xBE, 0xEF]
        );
        let utf16 = codec.encode("测试", ValueType::UnicodeString).unwrap();
        assert_eq!(
            codec.decode(&utf16, ValueType::UnicodeString).unwrap(),
            "测试"
        );
    }
}
