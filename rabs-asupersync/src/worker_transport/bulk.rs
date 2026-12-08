//! Lossless binary carriage of the existing bounded bulk JSON records.
//!
//! This is an ATP representation, not a second application protocol. The
//! receiver reconstructs the EXACT record before the existing session driver
//! validates its request, range, digest, manifest, and authority. Unknown fields
//! survive unchanged. Binary framing never authorizes execution or publication.
//!
//! ObjectData payload v1 is: magic/version (8 bytes), big-endian u32 prefix,
//! suffix and raw-data lengths, then the original JSON prefix, original JSON
//! suffix, and raw bytes. The prefix ends just after the payload's opening quote;
//! the suffix begins at its closing quote. Only canonical, unescaped lowercase
//! hex is replaced, so reconstruction preserves every input byte. Small chunks
//! for which the envelope would increase wire size remain ordinary Control.

use super::{MAX_JSON_RECORD, invalid};
use std::io;
use std::ops::Range;

const MAGIC: &[u8; 8] = b"RABSBIN\x01";
const HEADER_LEN: usize = 20;
const MAX_BULK_BYTES: usize = 64 * 1024;
const MAX_JSON_DEPTH: usize = 64;

const HEX_INVALID: u8 = 0xff;
const HEX_LUT: [u8; 256] = {
    let mut table = [HEX_INVALID; 256];
    let mut i = b'0';
    while i <= b'9' {
        table[i as usize] = i - b'0';
        i += 1;
    }
    let mut j = b'a';
    while j <= b'f' {
        table[j as usize] = j - b'a' + 10;
        j += 1;
    }
    table
};

/// Encode a recognized bulk record, or leave the original Control record
/// untouched. Unsupported JSON spellings are not normalized or reserialized.
pub(super) fn encode_record(record: &[u8]) -> io::Result<Option<Vec<u8>>> {
    if record.len() > MAX_JSON_RECORD || record.contains(&b'\n') {
        return Err(invalid("bulk JSON record exceeds its framing boundary"));
    }
    let Some(span) = payload_span(record) else {
        return Ok(None);
    };
    let encoded = &record[span.clone()];
    if !encoded.len().is_multiple_of(2) || encoded.len() / 2 > MAX_BULK_BYTES {
        return Ok(None);
    }
    let raw_len = encoded.len() / 2;
    let prefix_len = span.start;
    let suffix_len = record.len() - span.end;
    let wire_len = HEADER_LEN + prefix_len + suffix_len + raw_len;
    if wire_len >= record.len() {
        return Ok(None);
    }

    let mut payload = Vec::with_capacity(wire_len);
    payload.extend_from_slice(MAGIC);
    for length in [prefix_len, suffix_len, raw_len] {
        let length = u32::try_from(length)
            .map_err(|_| invalid("bulk record length exceeds its wire field"))?;
        payload.extend_from_slice(&length.to_be_bytes());
    }
    payload.extend_from_slice(&record[..span.start]);
    payload.extend_from_slice(&record[span.end..]);
    let raw_start = payload.len();
    payload.resize(raw_start + raw_len, 0);
    for (pair, slot) in encoded
        .as_chunks::<2>()
        .0
        .iter()
        .zip(&mut payload[raw_start..])
    {
        let high = HEX_LUT[usize::from(pair[0])];
        let low = HEX_LUT[usize::from(pair[1])];
        if (high | low) & 0xf0 != 0 {
            return Ok(None);
        }
        *slot = (high << 4) | low;
    }
    Ok(Some(payload))
}

/// Decode only the bounded binary representation of a recognized bulk record.
/// All untrusted lengths and the expanded record bound are checked BEFORE
/// allocating. A binary payload cannot smuggle another application message or
/// select a different string field by moving the prefix/suffix boundary.
pub(super) fn decode_record(payload: &[u8]) -> io::Result<Vec<u8>> {
    if payload.len() < HEADER_LEN
        || payload.len() > MAX_JSON_RECORD
        || &payload[..MAGIC.len()] != MAGIC
    {
        return Err(invalid("unsupported binary bulk envelope"));
    }
    let length = |offset: usize| -> io::Result<usize> {
        let bytes: [u8; 4] = payload[offset..offset + 4]
            .try_into()
            .map_err(|_| invalid("truncated bulk length"))?;
        usize::try_from(u32::from_be_bytes(bytes))
            .map_err(|_| invalid("bulk length exceeds address space"))
    };
    let prefix_len = length(8)?;
    let suffix_len = length(12)?;
    let raw_len = length(16)?;
    if raw_len > MAX_BULK_BYTES {
        return Err(invalid("binary bulk chunk exceeds its byte bound"));
    }
    let metadata_len = prefix_len
        .checked_add(suffix_len)
        .ok_or_else(|| invalid("bulk metadata length overflow"))?;
    let wire_len = HEADER_LEN
        .checked_add(metadata_len)
        .and_then(|length| length.checked_add(raw_len))
        .ok_or_else(|| invalid("bulk wire length overflow"))?;
    let expanded_len = raw_len
        .checked_mul(2)
        .and_then(|length| length.checked_add(metadata_len))
        .ok_or_else(|| invalid("expanded bulk length overflow"))?;
    if wire_len != payload.len() || expanded_len > MAX_JSON_RECORD || wire_len >= expanded_len {
        return Err(invalid("invalid binary bulk envelope lengths"));
    }

    // The exact total was validated above, so each component is now bounded.
    let prefix_end = HEADER_LEN + prefix_len;
    let suffix_end = prefix_end + suffix_len;
    let mut record = Vec::with_capacity(expanded_len);
    record.extend_from_slice(&payload[HEADER_LEN..prefix_end]);
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let hex_start = record.len();
    record.resize(hex_start + raw_len * 2, 0);
    for (&byte, pair) in payload[suffix_end..]
        .iter()
        .zip(record[hex_start..].as_chunks_mut::<2>().0)
    {
        pair[0] = DIGITS[usize::from(byte >> 4)];
        pair[1] = DIGITS[usize::from(byte & 0x0f)];
    }
    record.extend_from_slice(&payload[prefix_end..suffix_end]);
    if record.contains(&b'\n')
        || payload_span(&record) != Some(prefix_len..prefix_len + raw_len * 2)
    {
        return Err(invalid(
            "binary bulk envelope does not name its exact payload field",
        ));
    }
    Ok(record)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Locate, without copying or normalizing, the sole bulk string in the two
/// deployed schemas: worker data_hex and canonical-service chunk.bytes.
/// Escaped top-level/Chunk keys stay on the original Control path; otherwise
/// an escaped alias could conceal a duplicate discriminator or payload field.
fn payload_span(record: &[u8]) -> Option<Range<usize>> {
    let mut cursor = JsonCursor {
        bytes: record,
        at: 0,
    };
    cursor.take(b'{')?;
    let mut kind = None;
    let mut flat = None;
    let mut nested = None;
    if cursor.take(b'}').is_some() {
        return None;
    }
    loop {
        let key = cursor.string()?;
        let key = &record[key];
        if key.contains(&b'\\') {
            return None;
        }
        cursor.take(b':')?;
        match key {
            b"kind" if kind.is_none() => {
                let value = cursor.string()?;
                if !matches!(
                    &record[value.clone()],
                    b"source-chunk"
                        | b"toolchain-chunk"
                        | b"artifact-chunk"
                        | b"output-chunk"
                        | b"metadata-prefetch"
                ) {
                    // Control messages retain their original bytes. A Hello
                    // or large manifest need not be traversed after its kind
                    // has already excluded it from this representation.
                    return None;
                }
                kind = Some(value);
            }
            b"data_hex" if flat.is_none() => flat = Some(cursor.string()?),
            b"chunk" if nested.is_none() => nested = Some(cursor.chunk_bytes()?),
            b"kind" | b"data_hex" | b"chunk" => return None,
            _ => cursor.value(1)?,
        }
        if cursor.take(b'}').is_some() {
            break;
        }
        cursor.take(b',')?;
    }
    cursor.whitespace();
    if cursor.at != record.len() {
        return None;
    }
    // Only candidates need UTF-8 validation here; ordinary Control records
    // are parsed by their existing application decoder, unchanged.
    std::str::from_utf8(record).ok()?;
    match (&record[kind?], flat, nested) {
        (
            b"source-chunk" | b"toolchain-chunk" | b"artifact-chunk" | b"output-chunk"
            | b"metadata-prefetch",
            Some(span),
            None,
        )
        | (b"source-chunk" | b"toolchain-chunk" | b"artifact-chunk", None, Some(span)) => {
            Some(span)
        }
        _ => None,
    }
}

/// A bounded JSON span scanner, not an application decoder. It validates JSON
/// syntax so routing cannot be confused by a string, nested key, duplicate
/// discriminator, or trailing object. Domain validation remains in the driver.
struct JsonCursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl JsonCursor<'_> {
    fn whitespace(&mut self) {
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            // JSON permits only these four whitespace bytes (not VT or FF).
            if !matches!(self.bytes[self.at], b' ' | b'\t' | b'\r' | b'\n') {
                break;
            }
            self.at += 1;
        }
    }

    fn take(&mut self, byte: u8) -> Option<()> {
        self.whitespace();
        if self.bytes.get(self.at) == Some(&byte) {
            self.at += 1;
            Some(())
        } else {
            None
        }
    }

    fn hex_quad(&mut self) -> Option<u16> {
        let mut code = 0u16;
        for _ in 0..4 {
            let byte = *self.bytes.get(self.at)?;
            let digit = hex_digit(byte.to_ascii_lowercase())?;
            code = (code << 4) | u16::from(digit);
            self.at += 1;
        }
        Some(code)
    }

    fn string(&mut self) -> Option<Range<usize>> {
        self.take(b'"')?;
        let start = self.at;
        while let Some(offset) = self.bytes[self.at..]
            .iter()
            .position(|&byte| byte == b'"' || byte == b'\\' || byte < 0x20)
        {
            self.at += offset;
            let byte = self.bytes[self.at];
            self.at += 1;
            match byte {
                b'"' => return Some(start..self.at - 1),
                b'\\' => {
                    let escaped = *self.bytes.get(self.at)?;
                    self.at += 1;
                    match escaped {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {}
                        b'u' => {
                            let code = self.hex_quad()?;
                            if (0xd800..=0xdbff).contains(&code) {
                                if self.bytes.get(self.at..self.at + 2)? != b"\\u" {
                                    return None;
                                }
                                self.at += 2;
                                if !(0xdc00..=0xdfff).contains(&self.hex_quad()?) {
                                    return None;
                                }
                            } else if (0xdc00..=0xdfff).contains(&code) {
                                return None;
                            }
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            }
        }
        None
    }

    fn chunk_bytes(&mut self) -> Option<Range<usize>> {
        self.take(b'{')?;
        let mut payload = None;
        loop {
            let key = self.string()?;
            let key = &self.bytes[key];
            if key.contains(&b'\\') {
                return None;
            }
            let is_payload = key == b"bytes";
            self.take(b':')?;
            if is_payload {
                if payload.is_some() {
                    return None;
                }
                payload = Some(self.string()?);
            } else {
                self.value(2)?;
            }
            if self.take(b'}').is_some() {
                return payload;
            }
            self.take(b',')?;
        }
    }

    fn value(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_JSON_DEPTH {
            return None;
        }
        self.whitespace();
        match *self.bytes.get(self.at)? {
            b'"' => self.string().map(|_| ()),
            b'{' => {
                self.at += 1;
                if self.take(b'}').is_some() {
                    return Some(());
                }
                loop {
                    self.string()?;
                    self.take(b':')?;
                    self.value(depth + 1)?;
                    if self.take(b'}').is_some() {
                        return Some(());
                    }
                    self.take(b',')?;
                }
            }
            b'[' => {
                self.at += 1;
                if self.take(b']').is_some() {
                    return Some(());
                }
                loop {
                    self.value(depth + 1)?;
                    if self.take(b']').is_some() {
                        return Some(());
                    }
                    self.take(b',')?;
                }
            }
            b't' => self.literal(b"true"),
            b'f' => self.literal(b"false"),
            b'n' => self.literal(b"null"),
            b'-' | b'0'..=b'9' => self.number(),
            _ => None,
        }
    }

    fn literal(&mut self, literal: &[u8]) -> Option<()> {
        if self.bytes.get(self.at..self.at + literal.len())? != literal {
            return None;
        }
        self.at += literal.len();
        Some(())
    }

    fn digits(&mut self) -> Option<()> {
        let start = self.at;
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
            self.at += 1;
        }
        (self.at != start).then_some(())
    }

    fn number(&mut self) -> Option<()> {
        if self.bytes.get(self.at) == Some(&b'-') {
            self.at += 1;
        }
        if self.bytes.get(self.at) == Some(&b'0') {
            self.at += 1;
        } else {
            self.digits()?;
        }
        if self.bytes.get(self.at) == Some(&b'.') {
            self.at += 1;
            self.digits()?;
        }
        if matches!(self.bytes.get(self.at), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.bytes.get(self.at), Some(b'+' | b'-')) {
                self.at += 1;
            }
            self.digits()?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rabs_protocol::raw_bytes::encode_hex;

    fn flat(kind: &str, bytes: &[u8]) -> Vec<u8> {
        format!(
            r#"{{"kind":"{kind}","data_hex":"{}","request_id":17,"offset":0}}"#,
            encode_hex(bytes)
        )
        .into_bytes()
    }

    fn envelope(prefix: &[u8], suffix: &[u8], bytes: &[u8]) -> Vec<u8> {
        let mut payload = MAGIC.to_vec();
        for length in [prefix.len(), suffix.len(), bytes.len()] {
            payload.extend_from_slice(&u32::try_from(length).unwrap().to_be_bytes());
        }
        payload.extend_from_slice(prefix);
        payload.extend_from_slice(suffix);
        payload.extend_from_slice(bytes);
        payload
    }

    fn round_trip(record: &[u8]) -> Vec<u8> {
        let payload = encode_record(record).unwrap().expect("bulk record");
        assert!(payload.len() < record.len());
        assert_eq!(decode_record(&payload).unwrap(), record);
        payload
    }

    #[test]
    fn all_worker_bulk_kinds_round_trip_every_byte_value() {
        let bytes: Vec<u8> = (0..=255).collect();
        for kind in [
            "source-chunk",
            "toolchain-chunk",
            "artifact-chunk",
            "output-chunk",
            "metadata-prefetch",
        ] {
            round_trip(&flat(kind, &bytes));
        }
    }

    #[test]
    fn canonical_service_nested_chunks_preserve_exact_record_bytes() {
        for kind in ["source-chunk", "toolchain-chunk", "artifact-chunk"] {
            let record = format!(
                r#" {{ "chunk" : {{ "path":"lib/λ\\\".rs", "bytes":"{}", "offset":17, "sha256":"digest" }}, "kind":"{kind}" }} "#,
                "00ff".repeat(64),
            );
            round_trip(record.as_bytes());
        }
    }

    #[test]
    fn schema_metadata_unknown_fields_order_and_whitespace_are_not_rewritten() {
        let record = format!(
            r#" {{"unknown":{{"kind":"cancel","data_hex":"deadbeef","array":[true,false,null,-0,1.2500e+03,{{"text":"\uD83D\uDC0D"}}]}}, "data_hex" : "{}", "resume":{{"offset":42,"sha256":"keep"}}, "kind" : "source-chunk", "path":"café/😀.rs" }} "#,
            "12ab00ff".repeat(32),
        );
        round_trip(record.as_bytes());
    }

    #[test]
    fn golden_header_and_byte_sections_are_explicit_and_stable() {
        let prefix = br#"{"kind":"output-chunk","data_hex":""#;
        let suffix = br#"","eof":false}"#;
        let bytes = [0xa5; 32];
        let record = [prefix.as_slice(), encode_hex(&bytes).as_bytes(), suffix].concat();
        let payload = round_trip(&record);
        assert_eq!(&payload[..8], b"RABSBIN\x01");
        assert_eq!(&payload[8..12], &(prefix.len() as u32).to_be_bytes());
        assert_eq!(&payload[12..16], &(suffix.len() as u32).to_be_bytes());
        assert_eq!(&payload[16..20], &[0, 0, 0, 32]);
        assert_eq!(payload, envelope(prefix, suffix, &bytes));
    }

    #[test]
    fn maximum_real_chunk_nearly_halves_payload_without_hiding_fields() {
        let record = flat("toolchain-chunk", &vec![0xad; MAX_BULK_BYTES]);
        let payload = round_trip(&record);
        assert!(payload.len() * 100 < record.len() * 51);
        assert!(
            payload
                .windows(12)
                .any(|window| window == b"\"request_id\"")
        );
    }

    #[test]
    fn unsupported_ambiguous_or_noncanonical_records_remain_control() {
        let hex = "ab".repeat(32);
        let records = [
            format!(r#"{{"kind":"exec","data_hex":"{hex}"}}"#),
            format!(
                r#"{{"kind":"source-chunk","data_hex":"{}"}}"#,
                "AB".repeat(32)
            ),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}0"}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}gg"}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}\u0061\u0062"}}"#),
            format!(r#"{{"kind":"source-chunk","kind":"cancel","data_hex":"{hex}"}}"#),
            format!(r#"{{"kind":"source-chunk","k\u0069nd":"cancel","data_hex":"{hex}"}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}","data_hex":"{hex}"}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}","chunk":{{"bytes":"{hex}"}}}}"#),
            format!(r#"{{"kind":"source-chunk","chunk":{{"bytes":"{hex}","bytes":"{hex}"}}}}"#),
            format!(r#"{{"kind":"source-chunk","chunk":{{"b\u0079tes":"{hex}"}}}}"#),
            format!(r#"{{"kind":"output-chunk","chunk":{{"bytes":"{hex}"}}}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}"}}{{}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}",}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}","extra":01}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}","extra":1e}}"#),
            format!(r#"{{"kind":"source-chunk","data_hex":"{hex}","extra":"\uD800"}}"#),
        ];
        for record in records {
            assert!(
                encode_record(record.as_bytes()).unwrap().is_none(),
                "{record}"
            );
        }
        for count in [0, 1, HEADER_LEN] {
            assert!(
                encode_record(&flat("output-chunk", &vec![0; count]))
                    .unwrap()
                    .is_none()
            );
        }
        round_trip(&flat("output-chunk", &[0; HEADER_LEN + 1]));
        assert!(
            encode_record(&flat("source-chunk", &vec![0; MAX_BULK_BYTES + 1]))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn all_truncated_headers_and_bodies_and_trailing_bytes_are_refused() {
        let payload = round_trip(&flat("artifact-chunk", &[0xff; 128]));
        for length in 0..payload.len() {
            assert!(
                decode_record(&payload[..length]).is_err(),
                "accepted prefix {length}"
            );
        }
        let mut trailing = payload.clone();
        trailing.push(0);
        assert!(decode_record(&trailing).is_err());
        for offset in 0..MAGIC.len() {
            let mut invalid = payload.clone();
            invalid[offset] ^= 1;
            assert!(
                decode_record(&invalid).is_err(),
                "magic/version offset {offset}"
            );
        }
        for offset in [8, 12, 16] {
            for length in [0, 1, u32::MAX] {
                let mut invalid = payload.clone();
                invalid[offset..offset + 4].copy_from_slice(&length.to_be_bytes());
                assert!(
                    decode_record(&invalid).is_err(),
                    "length at {offset} = {length}"
                );
            }
        }
    }

    #[test]
    fn binary_envelopes_cannot_encode_control_or_choose_other_fields() {
        let bytes = [0; 32];
        for prefix in [
            br#"{"kind":"cancel","data_hex":""#.as_slice(),
            br#"{"kind":"source-chunk","kind":"exec","data_hex":""#,
            br#"{"kind":"source-chunk","k\u0069nd":"exec","data_hex":""#,
            br#"{"kind":"source-chunk","extra":{"data_hex":""#,
            br#"{"kind":"source-chunk","data_hex":0,"other":""#,
        ] {
            assert!(decode_record(&envelope(prefix, br#""}"#, &bytes)).is_err());
        }
        let prefix = br#"{"kind":"source-chunk","other":""#;
        let suffix = format!(r#"","data_hex":"{}"}}"#, "ab".repeat(32));
        assert!(decode_record(&envelope(prefix, suffix.as_bytes(), &bytes)).is_err());
        let prefix = br#"{"kind":"source-chunk","data_hex":"ab"#;
        assert!(decode_record(&envelope(prefix, br#""}"#, &bytes)).is_err());
    }

    #[test]
    fn expanded_json_size_and_nesting_are_bounded() {
        let base = flat("source-chunk", &[0; 32]);
        let mut record = base[..base.len() - 1].to_vec();
        record.extend_from_slice(b",\"extra\":\"");
        record.resize(MAX_JSON_RECORD - 2, b'x');
        record.extend_from_slice(b"\"}");
        assert_eq!(record.len(), MAX_JSON_RECORD);
        let mut payload = round_trip(&record);
        // Extend suffix with JSON whitespace and update its declared size. The
        // wire remains below MAX_JSON_RECORD; expanded-size admission refuses.
        let prefix_len = u32::from_be_bytes(payload[8..12].try_into().unwrap()) as usize;
        let suffix_len = u32::from_be_bytes(payload[12..16].try_into().unwrap());
        payload.insert(HEADER_LEN + prefix_len + suffix_len as usize, b' ');
        payload[12..16].copy_from_slice(&(suffix_len + 1).to_be_bytes());
        assert!(decode_record(&payload).is_err());
        record.push(b' ');
        assert!(encode_record(&record).is_err());

        let nested = format!(
            r#"{{"kind":"source-chunk","data_hex":"{}","extra":{}0{}}}"#,
            "ab".repeat(32),
            "[".repeat(MAX_JSON_DEPTH + 1),
            "]".repeat(MAX_JSON_DEPTH + 1),
        );
        assert!(encode_record(nested.as_bytes()).unwrap().is_none());
    }

    #[test]
    fn every_accepted_single_byte_mutation_has_an_exact_inverse() {
        let payload = round_trip(&flat("source-chunk", &[0xab; 64]));
        for index in 0..payload.len() {
            for replacement in [0, b'"', b'\\', b'\n', 0xff] {
                let mut changed = payload.clone();
                changed[index] = replacement;
                if let Ok(record) = decode_record(&changed) {
                    assert_eq!(encode_record(&record).unwrap(), Some(changed));
                }
            }
        }
    }
}
