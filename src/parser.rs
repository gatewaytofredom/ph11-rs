//! HTTP/1.1 ReceiveBuffer and wire-format line/header/body parsers.

use pyo3::prelude::*;
use pyo3::types::PyBytes;

use crate::errors::{local_protocol_error, remote_protocol_error};
use crate::headers::Headers;
use crate::simd::{
    find_blank_line, find_byte, find_crlf, is_field_value_inner, validate_field_value,
    validate_token, validate_vchar,
};

#[derive(Clone, Debug, Default)]
pub struct ReceiveBuffer {
    data: Vec<u8>,
    head: usize,
    next_line_search: usize,
    multiple_lines_search: usize,
}

impl ReceiveBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.data.len() - self.head
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.data[self.head..]
    }

    pub fn extend(&mut self, chunk: &[u8]) {
        if self.head == self.data.len() {
            self.data.clear();
            self.head = 0;
        }
        self.data.extend_from_slice(chunk);
    }

    fn maybe_compact(&mut self) {
        if self.head == self.data.len() {
            self.data.clear();
            self.head = 0;
        } else if self.head > 4096 && self.head * 2 >= self.data.len() {
            self.data.drain(..self.head);
            self.head = 0;
        }
    }

    fn extract_vec(&mut self, count: usize) -> Vec<u8> {
        let actual = count.min(self.len());
        let out = self.data[self.head..self.head + actual].to_vec();
        self.head += actual;
        self.next_line_search = 0;
        self.multiple_lines_search = 0;
        self.maybe_compact();
        out
    }

    pub fn maybe_extract_at_most(&mut self, count: usize) -> Option<Vec<u8>> {
        if self.is_empty() || count == 0 {
            return None;
        }
        Some(self.extract_vec(count))
    }

    pub fn maybe_extract_next_line(&mut self) -> Option<Vec<u8>> {
        let slice = self.as_slice();
        let search_start = self.next_line_search.saturating_sub(1);
        if let Some(rel_idx) = find_crlf(&slice[search_start..]) {
            let idx = search_start + rel_idx + 2;
            return Some(self.extract_vec(idx));
        }
        self.next_line_search = slice.len();
        None
    }

    pub fn maybe_extract_lines(&mut self) -> Option<Vec<Vec<u8>>> {
        let slice = self.as_slice();
        if slice.first() == Some(&b'\n') {
            self.extract_vec(1);
            return Some(Vec::new());
        }
        if slice.starts_with(b"\r\n") {
            self.extract_vec(2);
            return Some(Vec::new());
        }
        let search_start = self.multiple_lines_search;
        if let Some((_start, end_rel)) = find_blank_line(&slice[search_start..]) {
            let idx = search_start + end_rel;
            let block = self.extract_vec(idx);
            let mut lines: Vec<Vec<u8>> = block
                .split(|&b| b == b'\n')
                .map(|line| {
                    if let Some(&b'\r') = line.last() {
                        line[..line.len() - 1].to_vec()
                    } else {
                        line.to_vec()
                    }
                })
                .collect();
            if lines.len() >= 2 {
                lines.truncate(lines.len() - 2);
            }
            return Some(lines);
        }
        self.multiple_lines_search = slice.len().saturating_sub(2);
        None
    }

    #[inline]
    pub fn is_next_line_obviously_invalid_request_line(&self) -> bool {
        self.as_slice().first().is_some_and(|&b| b < 0x21)
    }
}

pub fn decode_header_lines(py: Python<'_>, lines: &[Vec<u8>]) -> PyResult<Headers> {
    // Obsolete line folding: lines starting with SP or HTAB
    let mut folded: Vec<Vec<u8>> = Vec::with_capacity(lines.len());
    for line in lines {
        if matches!(line.first(), Some(b' ' | b'\t')) {
            let Some(last) = folded.last_mut() else {
                return Err(local_protocol_error(
                    py,
                    "continuation line at start of headers",
                    400,
                ));
            };
            let trimmed_start = line
                .iter()
                .position(|&b| b != b' ' && b != b'\t')
                .unwrap_or(line.len());
            last.push(b' ');
            last.extend_from_slice(&line[trimmed_start..]);
        } else {
            folded.push(line.clone());
        }
    }

    let mut pairs = Vec::with_capacity(folded.len());
    for line in folded {
        let Some(colon_idx) = find_byte(&line, b':') else {
            let r = PyBytes::new(py, &line).repr()?;
            return Err(local_protocol_error(
                py,
                &format!("illegal header line: {}", r.to_cow()?),
                400,
            ));
        };
        let field_name = &line[..colon_idx];
        if !validate_token(field_name) {
            let r = PyBytes::new(py, &line).repr()?;
            return Err(local_protocol_error(
                py,
                &format!("illegal header line: {}", r.to_cow()?),
                400,
            ));
        }
        let mut val = &line[colon_idx + 1..];
        while let Some(&b' ' | &b'\t') = val.first() {
            val = &val[1..];
        }
        while let Some(&b' ' | &b'\t') = val.last() {
            val = &val[..val.len() - 1];
        }
        if !validate_field_value(val) {
            let r = PyBytes::new(py, &line).repr()?;
            return Err(local_protocol_error(
                py,
                &format!("illegal header line: {}", r.to_cow()?),
                400,
            ));
        }
        pairs.push((field_name.to_vec(), val.to_vec()));
    }
    Headers::from_raw_pairs(py, pairs, true)
}

pub fn parse_request_line(py: Python<'_>, line: &[u8]) -> PyResult<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let Some(sp1) = find_byte(line, b' ') else {
        return Err(local_protocol_error(
            py,
            &format!("illegal request line: {:?}", String::from_utf8_lossy(line)),
            400,
        ));
    };
    let rest = &line[sp1 + 1..];
    let Some(sp2_rel) = find_byte(rest, b' ') else {
        return Err(local_protocol_error(
            py,
            &format!("illegal request line: {:?}", String::from_utf8_lossy(line)),
            400,
        ));
    };
    let method = &line[..sp1];
    let target = &rest[..sp2_rel];
    let ver = &rest[sp2_rel + 1..];

    if !validate_token(method)
        || !validate_vchar(target)
        || ver.len() != 8
        || !ver.starts_with(b"HTTP/")
        || !ver[5].is_ascii_digit()
        || ver[6] != b'.'
        || !ver[7].is_ascii_digit()
    {
        return Err(local_protocol_error(
            py,
            &format!("illegal request line: {:?}", String::from_utf8_lossy(line)),
            400,
        ));
    }

    Ok((method.to_vec(), target.to_vec(), ver[5..8].to_vec()))
}

pub fn parse_status_line(py: Python<'_>, line: &[u8]) -> PyResult<(Vec<u8>, i64, Vec<u8>)> {
    if line.len() < 12
        || !line.starts_with(b"HTTP/")
        || !line[5].is_ascii_digit()
        || line[6] != b'.'
        || !line[7].is_ascii_digit()
        || line[8] != b' '
        || !line[9].is_ascii_digit()
        || !line[10].is_ascii_digit()
        || !line[11].is_ascii_digit()
    {
        return Err(local_protocol_error(
            py,
            &format!("illegal status line: {:?}", String::from_utf8_lossy(line)),
            400,
        ));
    }
    let http_version = line[5..8].to_vec();
    let status_code = ((line[9] - b'0') as i64) * 100
        + ((line[10] - b'0') as i64) * 10
        + ((line[11] - b'0') as i64);

    let reason = if line.len() == 12 {
        Vec::new()
    } else if line[12] == b' ' {
        let r = &line[13..];
        if !r.iter().all(|&b| is_field_value_inner(b)) {
            return Err(local_protocol_error(
                py,
                &format!("illegal status line: {:?}", String::from_utf8_lossy(line)),
                400,
            ));
        }
        r.to_vec()
    } else {
        return Err(local_protocol_error(
            py,
            &format!("illegal status line: {:?}", String::from_utf8_lossy(line)),
            400,
        ));
    };

    Ok((http_version, status_code, reason))
}

#[derive(Clone, Debug)]
pub enum BodyReader {
    ContentLength {
        length: u64,
        remaining: u64,
    },
    Chunked {
        bytes_in_chunk: u64,
        bytes_to_discard: &'static [u8],
        reading_trailer: bool,
    },
    Http10,
}

#[derive(Debug)]
pub enum ReadBodyResult {
    NeedData,
    Data {
        data: Vec<u8>,
        chunk_start: bool,
        chunk_end: bool,
    },
    EndOfMessage(Headers),
}

impl BodyReader {
    pub fn read(&mut self, py: Python<'_>, buf: &mut ReceiveBuffer) -> PyResult<ReadBodyResult> {
        match self {
            BodyReader::ContentLength { remaining, .. } => {
                if *remaining == 0 {
                    return Ok(ReadBodyResult::EndOfMessage(Headers::empty()));
                }
                let want = (*remaining).min(usize::MAX as u64) as usize;
                let Some(data) = buf.maybe_extract_at_most(want) else {
                    return Ok(ReadBodyResult::NeedData);
                };
                *remaining -= data.len() as u64;
                Ok(ReadBodyResult::Data {
                    data,
                    chunk_start: false,
                    chunk_end: false,
                })
            }
            BodyReader::Chunked {
                bytes_in_chunk,
                bytes_to_discard,
                reading_trailer,
            } => loop {
                if *reading_trailer {
                    let Some(lines) = buf.maybe_extract_lines() else {
                        return Ok(ReadBodyResult::NeedData);
                    };
                    let headers = decode_header_lines(py, &lines)?;
                    return Ok(ReadBodyResult::EndOfMessage(headers));
                }
                if !bytes_to_discard.is_empty() {
                    let Some(data) = buf.maybe_extract_at_most(bytes_to_discard.len()) else {
                        return Ok(ReadBodyResult::NeedData);
                    };
                    if data != bytes_to_discard[..data.len()] {
                        return Err(local_protocol_error(
                            py,
                            &format!(
                                "malformed chunk footer: {:?} (expected {:?})",
                                String::from_utf8_lossy(&data),
                                String::from_utf8_lossy(bytes_to_discard)
                            ),
                            400,
                        ));
                    }
                    *bytes_to_discard = &bytes_to_discard[data.len()..];
                    if !bytes_to_discard.is_empty() {
                        return Ok(ReadBodyResult::NeedData);
                    }
                }
                let chunk_start = if *bytes_in_chunk == 0 {
                    let Some(chunk_header) = buf.maybe_extract_next_line() else {
                        return Ok(ReadBodyResult::NeedData);
                    };
                    // Strip trailing \r\n
                    let mut hdr = &chunk_header[..chunk_header.len() - 2];
                    while let Some(&b' ' | &b'\t') = hdr.last() {
                        hdr = &hdr[..hdr.len() - 1];
                    }
                    let size_part = if let Some(semi) = find_byte(hdr, b';') {
                        &hdr[..semi]
                    } else {
                        hdr
                    };
                    if size_part.is_empty()
                        || size_part.len() > 20
                        || !size_part.iter().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err(local_protocol_error(
                            py,
                            &format!(
                                "illegal chunk header: {:?}",
                                String::from_utf8_lossy(&chunk_header)
                            ),
                            400,
                        ));
                    }
                    let size_str = std::str::from_utf8(size_part).unwrap_or("0");
                    let size = u64::from_str_radix(size_str, 16).map_err(|_| {
                        local_protocol_error(
                            py,
                            &format!(
                                "illegal chunk header: {:?}",
                                String::from_utf8_lossy(&chunk_header)
                            ),
                            400,
                        )
                    })?;
                    *bytes_in_chunk = size;
                    if *bytes_in_chunk == 0 {
                        *reading_trailer = true;
                        continue;
                    }
                    true
                } else {
                    false
                };
                let want = (*bytes_in_chunk).min(usize::MAX as u64) as usize;
                let Some(data) = buf.maybe_extract_at_most(want) else {
                    return Ok(ReadBodyResult::NeedData);
                };
                *bytes_in_chunk -= data.len() as u64;
                let chunk_end = if *bytes_in_chunk == 0 {
                    *bytes_to_discard = b"\r\n";
                    true
                } else {
                    false
                };
                return Ok(ReadBodyResult::Data {
                    data,
                    chunk_start,
                    chunk_end,
                });
            },
            BodyReader::Http10 => {
                let Some(data) = buf.maybe_extract_at_most(999_999_999) else {
                    return Ok(ReadBodyResult::NeedData);
                };
                Ok(ReadBodyResult::Data {
                    data,
                    chunk_start: false,
                    chunk_end: false,
                })
            }
        }
    }

    pub fn read_eof(&self, py: Python<'_>) -> PyResult<Option<Headers>> {
        match self {
            BodyReader::ContentLength { length, remaining } => Err(remote_protocol_error(
                py,
                &format!(
                    "peer closed connection without sending complete message body (received {} bytes, expected {})",
                    length - remaining,
                    length
                ),
                400,
            )),
            BodyReader::Chunked { .. } => Err(remote_protocol_error(
                py,
                "peer closed connection without sending complete message body (incomplete chunked read)",
                400,
            )),
            BodyReader::Http10 => Ok(Some(Headers::empty())),
        }
    }
}
