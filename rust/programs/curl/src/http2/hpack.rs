use std::collections::VecDeque;

use super::tables::{HUFFMAN_LENGTHS, STATIC_TABLE};
use crate::codec::HttpError;

/// The default table size, which this client never changes.
const MAX_TABLE_SIZE: usize = 4096;
const ENTRY_OVERHEAD: usize = 32;
/// Limits what a small block can expand to by repeating large table entries.
const MAX_DECODED_SIZE: usize = 256 * 1024;

const TRUNCATED: HttpError = HttpError::Protocol("truncated header block");

type Field = (Vec<u8>, Vec<u8>);

/// Appends a table size update to 0, as this encoder never uses the table.
pub fn encode_empty_table(output: &mut Vec<u8>) {
    encode_integer(0, 5, 0x20, output);
}

pub fn encode_field(name: &str, value: &str, output: &mut Vec<u8>) {
    if let Some(i) = STATIC_TABLE.iter().position(|&e| e == (name, value)) {
        return encode_integer(i + 1, 7, 0x80, output);
    }
    match STATIC_TABLE.iter().position(|e| e.0 == name) {
        Some(i) => encode_integer(i + 1, 4, 0, output),
        None => {
            output.push(0);
            encode_string(name, output);
        }
    }
    encode_string(value, output);
}

fn encode_string(string: &str, output: &mut Vec<u8>) {
    encode_integer(string.len(), 7, 0, output);
    output.extend_from_slice(string.as_bytes());
}

fn encode_integer(mut value: usize, prefix_bits: u32, flags: u8, output: &mut Vec<u8>) {
    let max = (1 << prefix_bits) - 1;
    if value < max {
        return output.push(flags | value as u8);
    }
    output.push(flags | max as u8);
    value -= max;
    while value >= 0x80 {
        output.push(value as u8 | 0x80);
        value >>= 7;
    }
    output.push(value as u8);
}

/// Decodes every header block of a connection, in order.
pub struct HpackDecoder {
    table: VecDeque<Field>,
    table_size: usize,
    max_table_size: usize,
    huffman: Huffman,
}

impl HpackDecoder {
    pub fn new() -> Self {
        Self {
            table: VecDeque::new(),
            table_size: 0,
            max_table_size: MAX_TABLE_SIZE,
            huffman: Huffman::new(),
        }
    }

    pub fn decode(&mut self, mut block: &[u8]) -> Result<Vec<(String, String)>, HttpError> {
        let mut fields = Vec::new();
        let mut decoded_size = 0;
        while let Some(&first) = block.first() {
            let (name, value) = if first & 0x80 != 0 {
                let index = decode_integer(&mut block, 7)?;
                self.entry(index)?
            } else if first & 0xe0 == 0x20 {
                let size = decode_integer(&mut block, 5)?;
                if size > MAX_TABLE_SIZE || !fields.is_empty() {
                    return Err(HttpError::Protocol("invalid header table size"));
                }
                self.max_table_size = size;
                self.evict(size);
                continue;
            } else {
                let indexed = first & 0x40 != 0;
                let name = match decode_integer(&mut block, if indexed { 6 } else { 4 })? {
                    0 => self.decode_string(&mut block)?,
                    index => self.entry(index)?.0,
                };
                let field = (name, self.decode_string(&mut block)?);
                if indexed {
                    self.insert(field.clone());
                }
                field
            };

            decoded_size += name.len() + value.len() + ENTRY_OVERHEAD;
            if decoded_size > MAX_DECODED_SIZE {
                return Err(HttpError::Protocol("response head too large"));
            }
            fields.push((
                String::from_utf8_lossy(&name).into_owned(),
                String::from_utf8_lossy(&value).into_owned(),
            ));
        }
        Ok(fields)
    }

    fn entry(&self, index: usize) -> Result<Field, HttpError> {
        const INVALID: HttpError = HttpError::Protocol("invalid header index");

        let index = index.checked_sub(1).ok_or(INVALID)?;
        match STATIC_TABLE.get(index) {
            Some((name, value)) => Ok((name.as_bytes().to_vec(), value.as_bytes().to_vec())),
            None => self
                .table
                .get(index - STATIC_TABLE.len())
                .cloned()
                .ok_or(INVALID),
        }
    }

    fn insert(&mut self, field: Field) {
        let size = field.0.len() + field.1.len() + ENTRY_OVERHEAD;
        self.evict(self.max_table_size.saturating_sub(size));
        // An entry larger than the table only empties it.
        if size <= self.max_table_size {
            self.table_size += size;
            self.table.push_front(field);
        }
    }

    /// Removes the oldest entries until the table is no larger than `size`.
    fn evict(&mut self, size: usize) {
        while self.table_size > size {
            let Some((name, value)) = self.table.pop_back() else {
                break;
            };
            self.table_size -= name.len() + value.len() + ENTRY_OVERHEAD;
        }
    }

    fn decode_string(&self, block: &mut &[u8]) -> Result<Vec<u8>, HttpError> {
        let huffman = block.first().is_some_and(|first| first & 0x80 != 0);
        let length = decode_integer(block, 7)?;
        let (string, rest) = block.split_at_checked(length).ok_or(TRUNCATED)?;
        *block = rest;
        if huffman {
            self.huffman.decode(string)
        } else {
            Ok(string.to_vec())
        }
    }
}

fn decode_integer(block: &mut &[u8], prefix_bits: u32) -> Result<usize, HttpError> {
    let mut next = || {
        let (&first, rest) = block.split_first().ok_or(TRUNCATED)?;
        *block = rest;
        Ok(first as usize)
    };

    let max = (1 << prefix_bits) - 1;
    let mut value = next()? & max;
    if value < max {
        return Ok(value);
    }
    for shift in [0, 7, 14, 21] {
        let byte = next()?;
        value += (byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(HttpError::Protocol("header integer too large"))
}

const MAX_CODE_LENGTH: usize = 30;
const END_OF_STRING: u16 = 256;

struct Huffman {
    /// Number of codes of each length.
    counts: [u32; MAX_CODE_LENGTH + 1],
    /// The symbols, in the order of their codes.
    symbols: Vec<u16>,
}

impl Huffman {
    fn new() -> Self {
        let mut counts = [0; MAX_CODE_LENGTH + 1];
        for length in HUFFMAN_LENGTHS {
            counts[length as usize] += 1;
        }
        let mut symbols: Vec<u16> = (0..=END_OF_STRING).collect();
        symbols.sort_by_key(|&symbol| HUFFMAN_LENGTHS[symbol as usize]);
        Self { counts, symbols }
    }

    fn decode(&self, input: &[u8]) -> Result<Vec<u8>, HttpError> {
        const INVALID: HttpError = HttpError::Protocol("invalid Huffman code");

        let mut output = Vec::with_capacity(input.len() * 2);
        let (mut code, mut length, mut first, mut index) = (0, 0, 0, 0);
        for bit in input
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |i| (byte >> i) as u32 & 1))
        {
            code = code << 1 | bit;
            length += 1;
            first <<= 1;
            let count = *self.counts.get(length).ok_or(INVALID)?;
            if code - first < count {
                match self.symbols[(index + code - first) as usize] {
                    END_OF_STRING => return Err(INVALID),
                    symbol => output.push(symbol as u8),
                }
                (code, length, first, index) = (0, 0, 0, 0);
            } else {
                first += count;
                index += count;
            }
        }

        // The padding is less than a byte, all ones.
        if length > 7 || code != (1 << length) - 1 {
            return Err(INVALID);
        }
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(hex: &str) -> Vec<u8> {
        let digits: Vec<u8> = hex.bytes().filter(|b| *b != b' ').collect();
        digits
            .chunks(2)
            .map(|pair| u8::from_str_radix(str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    fn check(decoder: &mut HpackDecoder, block: &str, expected: &[(&str, &str)]) {
        let fields = decoder.decode(&bytes(block)).unwrap();
        let fields: Vec<_> = fields
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_str()))
            .collect();
        assert_eq!(fields, expected);
    }

    /// RFC 7541, appendix C.4.
    #[test]
    fn decodes_rfc_example() {
        let mut decoder = HpackDecoder::new();
        let common = [
            (":method", "GET"),
            (":scheme", "http"),
            (":path", "/"),
            (":authority", "www.example.com"),
        ];
        check(
            &mut decoder,
            "8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff",
            &common,
        );
        let mut second = common.to_vec();
        second.push(("cache-control", "no-cache"));
        check(&mut decoder, "8286 84be 5886 a8eb 1064 9cbf", &second);
        assert_eq!(decoder.table_size, 110);
    }

    #[test]
    fn evicts_the_oldest_entries() {
        let mut decoder = HpackDecoder::new();
        // A table of 68 bytes holds two entries of 34.
        check(
            &mut decoder,
            "3f25 4001 6101 31 4001 6201 32 4001 6301 33 be bf",
            &[("a", "1"), ("b", "2"), ("c", "3"), ("c", "3"), ("b", "2")],
        );
        assert!(decoder.decode(&bytes("c0")).is_err());
    }

    #[test]
    fn encoded_fields_decode_back() {
        let long = "v".repeat(5000);
        let fields = [
            (":method", "GET"),
            (":path", "/x"),
            ("user-agent", &long),
            ("x-custom", ""),
        ];
        let mut block = Vec::new();
        encode_empty_table(&mut block);
        for (name, value) in fields {
            encode_field(name, value, &mut block);
        }
        let decoded = HpackDecoder::new().decode(&block).unwrap();
        assert!(decoded.iter().map(|(n, v)| (&**n, &**v)).eq(fields));
    }

    #[test]
    fn rejects_bad_blocks() {
        // Index 0, integer overflow, truncated string, table too large, bad Huffman padding.
        for block in ["80", "ffffffffffff", "0005 61", "3fe2 1f", "0001 6181 18"] {
            assert!(HpackDecoder::new().decode(&bytes(block)).is_err());
        }
    }
}
