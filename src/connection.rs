//! HTTP/1.1 Connection class and writers.

use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyDict, PyList};

use crate::errors::{local_protocol_error, remote_protocol_error};
use crate::events::{
    ConnectionClosed, Data, EndOfMessage, Event, InformationalResponse, Request, Response,
};
use crate::headers::Headers;
use crate::parser::{
    decode_header_lines, parse_request_line, parse_status_line, BodyReader, ReadBodyResult,
    ReceiveBuffer,
};
use crate::state::{ConnectionState, EventKind, Role, State, SwitchKind};

pub const DEFAULT_MAX_INCOMPLETE_EVENT_SIZE: usize = 16 * 1024;

#[derive(Clone, Debug)]
enum BodyWriter {
    ContentLength { remaining: i64 },
    Chunked,
    Http10,
}

#[derive(Clone, Debug)]
enum Framing {
    ContentLength(u64),
    Chunked,
    Http10,
}

fn body_framing(
    request_method: Option<&[u8]>,
    is_response: bool,
    status_code: i64,
    headers: &Headers,
) -> Framing {
    if is_response
        && (status_code == 204
            || status_code == 304
            || request_method == Some(b"HEAD".as_slice())
            || (request_method == Some(b"CONNECT".as_slice()) && (200..300).contains(&status_code)))
    {
        return Framing::ContentLength(0);
    }
    let te = headers.get_comma_header(b"transfer-encoding");
    if !te.is_empty() {
        return Framing::Chunked;
    }
    let cl = headers.get_comma_header(b"content-length");
    if !cl.is_empty() {
        if let Ok(s) = std::str::from_utf8(&cl[0]) {
            if let Ok(n) = s.parse::<u64>() {
                return Framing::ContentLength(n);
            }
        }
    }
    if is_response {
        Framing::Http10
    } else {
        Framing::ContentLength(0)
    }
}

fn is_keep_alive(headers: &Headers, http_version: &[u8]) -> bool {
    let conn = headers.get_comma_header(b"connection");
    if conn.iter().any(|v| v == b"close") {
        return false;
    }
    if http_version < b"1.1".as_slice() {
        return false;
    }
    true
}

fn has_expect_100_continue(headers: &Headers, http_version: &[u8]) -> bool {
    if http_version < b"1.1".as_slice() {
        return false;
    }
    let expect = headers.get_comma_header(b"expect");
    expect.iter().any(|v| v == b"100-continue")
}

fn write_headers_to_vec(headers: &Headers, buf: &mut Vec<u8>) {
    for item in &headers.items {
        if item.lower_name == b"host" {
            buf.extend_from_slice(&item.raw_name);
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(&item.value);
            buf.extend_from_slice(b"\r\n");
        }
    }
    for item in &headers.items {
        if item.lower_name != b"host" {
            buf.extend_from_slice(&item.raw_name);
            buf.extend_from_slice(b": ");
            buf.extend_from_slice(&item.value);
            buf.extend_from_slice(b"\r\n");
        }
    }
    buf.extend_from_slice(b"\r\n");
}

fn sentinel_for_role(py: Python<'_>, role: Role) -> PyResult<Py<PyAny>> {
    let m = py.import("ph11._sentinels")?;
    Ok(m.getattr(role.as_str())?.unbind())
}

fn sentinel_for_state(py: Python<'_>, state: State) -> PyResult<Py<PyAny>> {
    let m = py.import("ph11._sentinels")?;
    Ok(m.getattr(state.as_str())?.unbind())
}

fn sentinel_need_data(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let m = py.import("ph11._sentinels")?;
    Ok(m.getattr("NEED_DATA")?.unbind())
}

fn sentinel_paused(py: Python<'_>) -> PyResult<Py<PyAny>> {
    let m = py.import("ph11._sentinels")?;
    Ok(m.getattr("PAUSED")?.unbind())
}

fn role_from_py(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<Role> {
    let m = py.import("ph11._sentinels")?;
    let client = m.getattr("CLIENT")?;
    let server = m.getattr("SERVER")?;
    if obj.is(&client) {
        Ok(Role::Client)
    } else if obj.is(&server) {
        Ok(Role::Server)
    } else {
        let r = obj.repr()?;
        Err(PyValueError::new_err(format!(
            "expected CLIENT or SERVER, not {}",
            r.to_cow()?
        )))
    }
}

#[pyclass(module = "ph11._ph11")]
pub struct Connection {
    max_incomplete_event_size: usize,
    our_role_val: Role,
    their_role_val: Role,
    cstate: ConnectionState,
    receive_buffer: ReceiveBuffer,
    receive_buffer_closed: bool,
    their_http_version_val: Option<Vec<u8>>,
    request_method: Option<Vec<u8>>,
    client_is_waiting_for_100_continue_val: bool,
    body_reader: Option<BodyReader>,
    body_writer: Option<BodyWriter>,
}

impl Connection {
    fn respond_to_state_changes(
        &mut self,
        old_our: State,
        old_their: State,
        is_response: bool,
        status_code: i64,
        headers: Option<&Headers>,
    ) {
        let new_our = self.cstate.get(self.our_role_val);
        if new_our != old_our {
            self.body_writer = if new_our == State::SendBody {
                let framing = body_framing(
                    self.request_method.as_deref(),
                    is_response,
                    status_code,
                    headers.expect("headers required on SEND_BODY"),
                );
                Some(match framing {
                    Framing::ContentLength(n) => BodyWriter::ContentLength {
                        remaining: n as i64,
                    },
                    Framing::Chunked => BodyWriter::Chunked,
                    Framing::Http10 => BodyWriter::Http10,
                })
            } else {
                None
            };
        }
        let new_their = self.cstate.get(self.their_role_val);
        if new_their != old_their {
            self.body_reader = if new_their == State::SendBody {
                let framing = body_framing(
                    self.request_method.as_deref(),
                    is_response,
                    status_code,
                    headers.expect("headers required on SEND_BODY"),
                );
                Some(match framing {
                    Framing::ContentLength(n) => BodyReader::ContentLength {
                        length: n,
                        remaining: n,
                    },
                    Framing::Chunked => BodyReader::Chunked {
                        bytes_in_chunk: 0,
                        bytes_to_discard: b"",
                        reading_trailer: false,
                    },
                    Framing::Http10 => BodyReader::Http10,
                })
            } else {
                None
            };
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_event_internal(
        &mut self,
        py: Python<'_>,
        role: Role,
        kind: EventKind,
        method: Option<&[u8]>,
        http_version: Option<&[u8]>,
        status_code: i64,
        headers: Option<&Headers>,
    ) -> PyResult<()> {
        let old_our = self.cstate.get(self.our_role_val);
        let old_their = self.cstate.get(self.their_role_val);

        if role == Role::Client && kind == EventKind::Request {
            if method == Some(b"CONNECT".as_slice()) {
                self.cstate
                    .process_client_switch_proposal(SwitchKind::Connect);
            }
            if let Some(h) = headers {
                if !h.get_comma_header(b"upgrade").is_empty() {
                    self.cstate
                        .process_client_switch_proposal(SwitchKind::Upgrade);
                }
            }
        }

        let server_switch = if role == Role::Server {
            if kind == EventKind::InformationalResponse && status_code == 101 {
                Some(SwitchKind::Upgrade)
            } else if kind == EventKind::Response
                && self.cstate.pending_switch_connect
                && (200..300).contains(&status_code)
            {
                Some(SwitchKind::Connect)
            } else {
                None
            }
        } else {
            None
        };

        self.cstate
            .process_event(role, kind, server_switch)
            .map_err(|msg| local_protocol_error(py, &msg, 400))?;

        if kind == EventKind::Request {
            if let Some(m) = method {
                self.request_method = Some(m.to_vec());
            }
        }

        if role == self.their_role_val
            && matches!(
                kind,
                EventKind::Request | EventKind::Response | EventKind::InformationalResponse
            )
        {
            if let Some(v) = http_version {
                self.their_http_version_val = Some(v.to_vec());
            }
        }

        if matches!(kind, EventKind::Request | EventKind::Response) {
            if let (Some(h), Some(v)) = (headers, http_version) {
                if !is_keep_alive(h, v) {
                    self.cstate.process_keep_alive_disabled();
                }
            }
        }

        if kind == EventKind::Request {
            if let (Some(h), Some(v)) = (headers, http_version) {
                if has_expect_100_continue(h, v) {
                    self.client_is_waiting_for_100_continue_val = true;
                }
            }
        }
        if matches!(kind, EventKind::InformationalResponse | EventKind::Response) {
            self.client_is_waiting_for_100_continue_val = false;
        }
        if role == Role::Client && matches!(kind, EventKind::Data | EventKind::EndOfMessage) {
            self.client_is_waiting_for_100_continue_val = false;
        }

        self.respond_to_state_changes(
            old_our,
            old_their,
            kind == EventKind::Response,
            status_code,
            headers,
        );
        Ok(())
    }

    fn clean_up_response_headers(
        &self,
        py: Python<'_>,
        resp_headers: &Headers,
        status_code: i64,
        http_version: &[u8],
    ) -> PyResult<Headers> {
        let mut headers = resp_headers.clone();
        let mut need_close = false;
        let method_for_choosing = match self.request_method.as_deref() {
            Some(b"HEAD") => Some(b"GET".as_slice()),
            other => other,
        };
        let framing = body_framing(method_for_choosing, true, status_code, &headers);
        if matches!(framing, Framing::Chunked | Framing::Http10) {
            headers = headers.set_comma_header(py, b"content-length", &[])?;
            let is_http10_peer = match self.their_http_version_val.as_deref() {
                None => true,
                Some(v) => v < b"1.1".as_slice(),
            };
            if is_http10_peer {
                headers = headers.set_comma_header(py, b"transfer-encoding", &[])?;
                if self.request_method.as_deref() != Some(b"HEAD".as_slice()) {
                    need_close = true;
                }
            } else {
                headers =
                    headers.set_comma_header(py, b"transfer-encoding", &[b"chunked".to_vec()])?;
            }
        }
        if !self.cstate.keep_alive || need_close {
            let mut conn: Vec<Vec<u8>> = headers
                .get_comma_header(b"connection")
                .into_iter()
                .filter(|v| v != b"keep-alive")
                .collect();
            if !conn.iter().any(|v| v == b"close") {
                conn.push(b"close".to_vec());
            }
            conn.sort();
            conn.dedup();
            headers = headers.set_comma_header(py, b"connection", &conn)?;
        }
        let _ = http_version;
        Ok(headers)
    }

    fn next_event_inner(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let state = self.cstate.get(self.their_role_val);
        if state == State::Done && !self.receive_buffer.is_empty() {
            return sentinel_paused(py);
        }
        if state == State::MightSwitchProtocol || state == State::SwitchedProtocol {
            return sentinel_paused(py);
        }

        enum ParsedEvent {
            None,
            Request {
                method: Vec<u8>,
                target: Vec<u8>,
                http_version: Vec<u8>,
                headers: Headers,
            },
            InfoResponse {
                status_code: i64,
                http_version: Vec<u8>,
                reason: Vec<u8>,
                headers: Headers,
            },
            Response {
                status_code: i64,
                http_version: Vec<u8>,
                reason: Vec<u8>,
                headers: Headers,
            },
            Data {
                data: Vec<u8>,
                chunk_start: bool,
                chunk_end: bool,
            },
            EndOfMessage(Headers),
            ConnectionClosed,
        }

        let mut parsed = match (self.their_role_val, state) {
            (Role::Client, State::Idle) => {
                if let Some(lines) = self.receive_buffer.maybe_extract_lines() {
                    if lines.is_empty() {
                        return Err(local_protocol_error(py, "no request line received", 400));
                    }
                    let (method, target, http_version) = parse_request_line(py, &lines[0])?;
                    let headers = decode_header_lines(py, &lines[1..])?;
                    let host_count = headers.has_host_count();
                    if http_version == b"1.1" && host_count == 0 {
                        return Err(local_protocol_error(
                            py,
                            "Missing mandatory Host: header",
                            400,
                        ));
                    }
                    if host_count > 1 {
                        return Err(local_protocol_error(
                            py,
                            "Found multiple Host: headers",
                            400,
                        ));
                    }
                    ParsedEvent::Request {
                        method,
                        target,
                        http_version,
                        headers,
                    }
                } else if self
                    .receive_buffer
                    .is_next_line_obviously_invalid_request_line()
                {
                    return Err(local_protocol_error(py, "illegal request line", 400));
                } else {
                    ParsedEvent::None
                }
            }
            (Role::Server, State::Idle) | (Role::Server, State::SendResponse) => {
                if let Some(lines) = self.receive_buffer.maybe_extract_lines() {
                    if lines.is_empty() {
                        return Err(local_protocol_error(py, "no response line received", 400));
                    }
                    let (http_version, status_code, reason) = parse_status_line(py, &lines[0])?;
                    let headers = decode_header_lines(py, &lines[1..])?;
                    if status_code < 200 {
                        ParsedEvent::InfoResponse {
                            status_code,
                            http_version,
                            reason,
                            headers,
                        }
                    } else {
                        ParsedEvent::Response {
                            status_code,
                            http_version,
                            reason,
                            headers,
                        }
                    }
                } else if self
                    .receive_buffer
                    .is_next_line_obviously_invalid_request_line()
                {
                    return Err(local_protocol_error(py, "illegal request line", 400));
                } else {
                    ParsedEvent::None
                }
            }
            (_, State::SendBody) => {
                let reader = self
                    .body_reader
                    .as_mut()
                    .expect("body_reader must exist in SEND_BODY");
                match reader.read(py, &mut self.receive_buffer)? {
                    ReadBodyResult::NeedData => ParsedEvent::None,
                    ReadBodyResult::Data {
                        data,
                        chunk_start,
                        chunk_end,
                    } => ParsedEvent::Data {
                        data,
                        chunk_start,
                        chunk_end,
                    },
                    ReadBodyResult::EndOfMessage(headers) => ParsedEvent::EndOfMessage(headers),
                }
            }
            (_, State::Done | State::MustClose | State::Closed) => {
                if !self.receive_buffer.is_empty() {
                    return Err(local_protocol_error(py, "Got data when expecting EOF", 400));
                }
                ParsedEvent::None
            }
            _ => ParsedEvent::None,
        };

        if matches!(parsed, ParsedEvent::None)
            && self.receive_buffer.is_empty()
            && self.receive_buffer_closed
        {
            if let Some(reader) = &self.body_reader {
                if let Some(headers) = reader.read_eof(py)? {
                    parsed = ParsedEvent::EndOfMessage(headers);
                }
            } else {
                parsed = ParsedEvent::ConnectionClosed;
            }
        }

        match parsed {
            ParsedEvent::None => {
                if self.receive_buffer.len() > self.max_incomplete_event_size {
                    return Err(remote_protocol_error(py, "Receive buffer too long", 431));
                }
                if self.receive_buffer_closed {
                    return Err(remote_protocol_error(
                        py,
                        "peer unexpectedly closed connection",
                        400,
                    ));
                }
                sentinel_need_data(py)
            }
            ParsedEvent::Request {
                method,
                target,
                http_version,
                headers,
            } => {
                self.process_event_internal(
                    py,
                    self.their_role_val,
                    EventKind::Request,
                    Some(&method),
                    Some(&http_version),
                    0,
                    Some(&headers),
                )?;
                let req = Request::from_parts(py, method, target, http_version, headers)?;
                Ok(Py::new(py, (req, Event))?.into_any())
            }
            ParsedEvent::InfoResponse {
                status_code,
                http_version,
                reason,
                headers,
            } => {
                self.process_event_internal(
                    py,
                    self.their_role_val,
                    EventKind::InformationalResponse,
                    None,
                    Some(&http_version),
                    status_code,
                    Some(&headers),
                )?;
                let ev = InformationalResponse {
                    status_code_val: status_code,
                    headers_val: Py::new(py, headers)?,
                    http_version_bytes: http_version,
                    reason_bytes: reason,
                };
                Ok(Py::new(py, (ev, Event))?.into_any())
            }
            ParsedEvent::Response {
                status_code,
                http_version,
                reason,
                headers,
            } => {
                self.process_event_internal(
                    py,
                    self.their_role_val,
                    EventKind::Response,
                    None,
                    Some(&http_version),
                    status_code,
                    Some(&headers),
                )?;
                let ev = Response {
                    status_code_val: status_code,
                    headers_val: Py::new(py, headers)?,
                    http_version_bytes: http_version,
                    reason_bytes: reason,
                };
                Ok(Py::new(py, (ev, Event))?.into_any())
            }
            ParsedEvent::Data {
                data,
                chunk_start,
                chunk_end,
            } => {
                self.process_event_internal(
                    py,
                    self.their_role_val,
                    EventKind::Data,
                    None,
                    None,
                    0,
                    None,
                )?;
                let ev = Data {
                    data_obj: PyBytes::new(py, &data).into_any().unbind(),
                    chunk_start_val: chunk_start,
                    chunk_end_val: chunk_end,
                };
                Ok(Py::new(py, (ev, Event))?.into_any())
            }
            ParsedEvent::EndOfMessage(headers) => {
                self.process_event_internal(
                    py,
                    self.their_role_val,
                    EventKind::EndOfMessage,
                    None,
                    None,
                    0,
                    Some(&headers),
                )?;
                let ev = EndOfMessage {
                    headers_val: Py::new(py, headers)?,
                };
                Ok(Py::new(py, (ev, Event))?.into_any())
            }
            ParsedEvent::ConnectionClosed => {
                self.process_event_internal(
                    py,
                    self.their_role_val,
                    EventKind::ConnectionClosed,
                    None,
                    None,
                    0,
                    None,
                )?;
                Ok(Py::new(py, (ConnectionClosed, Event))?.into_any())
            }
        }
    }

    fn send_internal(
        &mut self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
        passthrough: bool,
    ) -> PyResult<Option<Py<PyAny>>> {
        if self.cstate.get(self.our_role_val) == State::Error {
            return Err(local_protocol_error(
                py,
                "Can't send data when our state is ERROR",
                400,
            ));
        }

        let res = self.send_try(py, event, passthrough);
        if res.is_err() {
            let old_our = self.cstate.get(self.our_role_val);
            let old_their = self.cstate.get(self.their_role_val);
            self.cstate.process_error(self.our_role_val);
            self.respond_to_state_changes(old_our, old_their, false, 0, None);
        }
        res
    }

    fn send_try(
        &mut self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
        passthrough: bool,
    ) -> PyResult<Option<Py<PyAny>>> {
        if let Ok(req) = event.cast::<Request>() {
            let req_b = req.borrow();
            let headers = req_b.headers_val.borrow(py).clone();
            if req_b.http_version_bytes != b"1.1" {
                return Err(local_protocol_error(py, "I only send HTTP/1.1", 400));
            }
            self.process_event_internal(
                py,
                self.our_role_val,
                EventKind::Request,
                Some(&req_b.method_bytes),
                Some(&req_b.http_version_bytes),
                0,
                Some(&headers),
            )?;
            let mut out = Vec::with_capacity(128 + headers.items.len() * 48);
            out.extend_from_slice(&req_b.method_bytes);
            out.push(b' ');
            out.extend_from_slice(&req_b.target_bytes);
            out.extend_from_slice(b" HTTP/1.1\r\n");
            write_headers_to_vec(&headers, &mut out);
            let py_b = PyBytes::new(py, &out);
            if passthrough {
                return Ok(Some(PyList::new(py, [py_b])?.into_any().unbind()));
            }
            return Ok(Some(py_b.into_any().unbind()));
        }

        if let Ok(resp) = event.cast::<Response>() {
            let resp_b = resp.borrow();
            if resp_b.http_version_bytes != b"1.1" {
                return Err(local_protocol_error(py, "I only send HTTP/1.1", 400));
            }
            let cleaned_headers = self.clean_up_response_headers(
                py,
                &resp_b.headers_val.borrow(py),
                resp_b.status_code_val,
                &resp_b.http_version_bytes,
            )?;
            self.process_event_internal(
                py,
                self.our_role_val,
                EventKind::Response,
                None,
                Some(&resp_b.http_version_bytes),
                resp_b.status_code_val,
                Some(&cleaned_headers),
            )?;
            let mut out = Vec::with_capacity(128 + cleaned_headers.items.len() * 48);
            out.extend_from_slice(b"HTTP/1.1 ");
            out.extend_from_slice(resp_b.status_code_val.to_string().as_bytes());
            out.push(b' ');
            out.extend_from_slice(&resp_b.reason_bytes);
            out.extend_from_slice(b"\r\n");
            write_headers_to_vec(&cleaned_headers, &mut out);
            let py_b = PyBytes::new(py, &out);
            if passthrough {
                return Ok(Some(PyList::new(py, [py_b])?.into_any().unbind()));
            }
            return Ok(Some(py_b.into_any().unbind()));
        }

        if let Ok(info) = event.cast::<InformationalResponse>() {
            let info_b = info.borrow();
            if info_b.http_version_bytes != b"1.1" {
                return Err(local_protocol_error(py, "I only send HTTP/1.1", 400));
            }
            let headers = info_b.headers_val.borrow(py).clone();
            self.process_event_internal(
                py,
                self.our_role_val,
                EventKind::InformationalResponse,
                None,
                Some(&info_b.http_version_bytes),
                info_b.status_code_val,
                Some(&headers),
            )?;
            let mut out = Vec::with_capacity(128 + headers.items.len() * 48);
            out.extend_from_slice(b"HTTP/1.1 ");
            out.extend_from_slice(info_b.status_code_val.to_string().as_bytes());
            out.push(b' ');
            out.extend_from_slice(&info_b.reason_bytes);
            out.extend_from_slice(b"\r\n");
            write_headers_to_vec(&headers, &mut out);
            let py_b = PyBytes::new(py, &out);
            if passthrough {
                return Ok(Some(PyList::new(py, [py_b])?.into_any().unbind()));
            }
            return Ok(Some(py_b.into_any().unbind()));
        }

        if let Ok(data_ev) = event.cast::<Data>() {
            let data_obj = data_ev.borrow().data_obj.clone_ref(py);
            let data_bound = data_obj.bind(py);
            let data_len = data_bound.len()?;
            let mut writer = self.body_writer.take();
            self.process_event_internal(
                py,
                self.our_role_val,
                EventKind::Data,
                None,
                None,
                0,
                None,
            )?;
            let Some(ref mut w) = writer else {
                return Err(local_protocol_error(py, "unexpected Data event", 400));
            };
            let result = match w {
                BodyWriter::ContentLength { remaining } => {
                    *remaining -= data_len as i64;
                    if *remaining < 0 {
                        return Err(local_protocol_error(
                            py,
                            "Too much data for declared Content-Length",
                            400,
                        ));
                    }
                    if passthrough {
                        Some(PyList::new(py, [data_bound])?.into_any().unbind())
                    } else if let Ok(b) = data_bound.cast::<PyBytes>() {
                        Some(b.clone().into_any().unbind())
                    } else {
                        let b = py
                            .import("builtins")?
                            .getattr("bytes")?
                            .call1((data_bound,))?;
                        Some(b.into_any().unbind())
                    }
                }
                BodyWriter::Chunked => {
                    if data_len == 0 {
                        if passthrough {
                            Some(PyList::empty(py).into_any().unbind())
                        } else {
                            Some(PyBytes::new(py, b"").into_any().unbind())
                        }
                    } else if passthrough {
                        let hdr = PyBytes::new(py, format!("{:x}\r\n", data_len).as_bytes());
                        let crlf = PyBytes::new(py, b"\r\n");
                        let list = PyList::new(py, [hdr.as_any(), data_bound, crlf.as_any()])?;
                        Some(list.into_any().unbind())
                    } else {
                        let hdr_str = format!("{:x}\r\n", data_len);
                        let mut out = Vec::with_capacity(hdr_str.len() + data_len + 2);
                        out.extend_from_slice(hdr_str.as_bytes());
                        if let Ok(b) = data_bound.cast::<PyBytes>() {
                            out.extend_from_slice(b.as_bytes());
                        } else if let Ok(ba) = data_bound.cast::<PyByteArray>() {
                            out.extend_from_slice(&ba.to_vec());
                        } else {
                            let b_obj = py
                                .import("builtins")?
                                .getattr("bytes")?
                                .call1((data_bound,))?;
                            out.extend_from_slice(b_obj.cast::<PyBytes>()?.as_bytes());
                        }
                        out.extend_from_slice(b"\r\n");
                        Some(PyBytes::new(py, &out).into_any().unbind())
                    }
                }
                BodyWriter::Http10 => {
                    if passthrough {
                        Some(PyList::new(py, [data_bound])?.into_any().unbind())
                    } else if let Ok(b) = data_bound.cast::<PyBytes>() {
                        Some(b.clone().into_any().unbind())
                    } else {
                        let b = py
                            .import("builtins")?
                            .getattr("bytes")?
                            .call1((data_bound,))?;
                        Some(b.into_any().unbind())
                    }
                }
            };
            self.body_writer = writer;
            return Ok(result);
        }

        if let Ok(eom) = event.cast::<EndOfMessage>() {
            let headers = eom.borrow().headers_val.borrow(py).clone();
            let writer = self.body_writer.take();
            self.process_event_internal(
                py,
                self.our_role_val,
                EventKind::EndOfMessage,
                None,
                None,
                0,
                Some(&headers),
            )?;
            let Some(w) = writer else {
                return Err(local_protocol_error(
                    py,
                    "unexpected EndOfMessage event",
                    400,
                ));
            };
            match w {
                BodyWriter::ContentLength { remaining } => {
                    if remaining != 0 {
                        return Err(local_protocol_error(
                            py,
                            "Too little data for declared Content-Length",
                            400,
                        ));
                    }
                    if !headers.items.is_empty() {
                        return Err(local_protocol_error(
                            py,
                            "Content-Length and trailers don't mix",
                            400,
                        ));
                    }
                    if passthrough {
                        return Ok(Some(PyList::empty(py).into_any().unbind()));
                    }
                    return Ok(Some(PyBytes::new(py, b"").into_any().unbind()));
                }
                BodyWriter::Chunked => {
                    let mut out = Vec::with_capacity(16 + headers.items.len() * 48);
                    out.extend_from_slice(b"0\r\n");
                    write_headers_to_vec(&headers, &mut out);
                    let py_b = PyBytes::new(py, &out);
                    if passthrough {
                        return Ok(Some(PyList::new(py, [py_b])?.into_any().unbind()));
                    }
                    return Ok(Some(py_b.into_any().unbind()));
                }
                BodyWriter::Http10 => {
                    if !headers.items.is_empty() {
                        return Err(local_protocol_error(
                            py,
                            "can't send trailers to HTTP/1.0 client",
                            400,
                        ));
                    }
                    if passthrough {
                        return Ok(Some(PyList::empty(py).into_any().unbind()));
                    }
                    return Ok(Some(PyBytes::new(py, b"").into_any().unbind()));
                }
            }
        }

        if event.cast::<ConnectionClosed>().is_ok() {
            self.process_event_internal(
                py,
                self.our_role_val,
                EventKind::ConnectionClosed,
                None,
                None,
                0,
                None,
            )?;
            return Ok(None);
        }

        Err(local_protocol_error(py, "unknown event type", 400))
    }
}

#[pymethods]
impl Connection {
    #[new]
    #[pyo3(signature = (our_role, max_incomplete_event_size=DEFAULT_MAX_INCOMPLETE_EVENT_SIZE))]
    fn py_new(
        py: Python<'_>,
        our_role: &Bound<'_, PyAny>,
        max_incomplete_event_size: usize,
    ) -> PyResult<Self> {
        let role = role_from_py(py, our_role)?;
        let their = match role {
            Role::Client => Role::Server,
            Role::Server => Role::Client,
        };
        Ok(Self {
            max_incomplete_event_size,
            our_role_val: role,
            their_role_val: their,
            cstate: ConnectionState::new(),
            receive_buffer: ReceiveBuffer::new(),
            receive_buffer_closed: false,
            their_http_version_val: None,
            request_method: None,
            client_is_waiting_for_100_continue_val: false,
            body_reader: None,
            body_writer: None,
        })
    }

    #[getter]
    fn our_role(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        sentinel_for_role(py, self.our_role_val)
    }

    #[getter]
    fn their_role(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        sentinel_for_role(py, self.their_role_val)
    }

    #[getter]
    fn states<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyDict>> {
        let d = PyDict::new(py);
        d.set_item(
            sentinel_for_role(py, Role::Client)?,
            sentinel_for_state(py, self.cstate.client)?,
        )?;
        d.set_item(
            sentinel_for_role(py, Role::Server)?,
            sentinel_for_state(py, self.cstate.server)?,
        )?;
        Ok(d)
    }

    #[getter]
    fn our_state(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        sentinel_for_state(py, self.cstate.get(self.our_role_val))
    }

    #[getter]
    fn their_state(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        sentinel_for_state(py, self.cstate.get(self.their_role_val))
    }

    #[getter]
    fn their_http_version(&self, py: Python<'_>) -> Option<Py<PyBytes>> {
        self.their_http_version_val
            .as_ref()
            .map(|v| PyBytes::new(py, v).unbind())
    }

    #[getter]
    fn client_is_waiting_for_100_continue(&self) -> bool {
        self.client_is_waiting_for_100_continue_val
    }

    #[getter]
    fn they_are_waiting_for_100_continue(&self) -> bool {
        self.their_role_val == Role::Client && self.client_is_waiting_for_100_continue_val
    }

    #[getter]
    fn trailing_data(&self, py: Python<'_>) -> (Py<PyBytes>, bool) {
        (
            PyBytes::new(py, self.receive_buffer.as_slice()).unbind(),
            self.receive_buffer_closed,
        )
    }

    fn start_next_cycle(&mut self, py: Python<'_>) -> PyResult<()> {
        let old_our = self.cstate.get(self.our_role_val);
        let old_their = self.cstate.get(self.their_role_val);
        self.cstate
            .start_next_cycle()
            .map_err(|msg| local_protocol_error(py, &msg, 400))?;
        self.request_method = None;
        self.respond_to_state_changes(old_our, old_their, false, 0, None);
        Ok(())
    }

    fn receive_data(&mut self, py: Python<'_>, data: &Bound<'_, PyAny>) -> PyResult<()> {
        if let Ok(b) = data.cast::<PyBytes>() {
            let slice = b.as_bytes();
            if slice.is_empty() {
                self.receive_buffer_closed = true;
            } else {
                if self.receive_buffer_closed {
                    return Err(PyRuntimeError::new_err(
                        "received close, then received more data?",
                    ));
                }
                self.receive_buffer.extend(slice);
            }
            return Ok(());
        }
        if let Ok(ba) = data.cast::<PyByteArray>() {
            let vec = ba.to_vec();
            if vec.is_empty() {
                self.receive_buffer_closed = true;
            } else {
                if self.receive_buffer_closed {
                    return Err(PyRuntimeError::new_err(
                        "received close, then received more data?",
                    ));
                }
                self.receive_buffer.extend(&vec);
            }
            return Ok(());
        }
        let b_obj = py.import("builtins")?.getattr("bytes")?.call1((data,))?;
        let slice = b_obj.cast::<PyBytes>()?.as_bytes();
        if slice.is_empty() {
            self.receive_buffer_closed = true;
        } else {
            if self.receive_buffer_closed {
                return Err(PyRuntimeError::new_err(
                    "received close, then received more data?",
                ));
            }
            self.receive_buffer.extend(slice);
        }
        Ok(())
    }

    fn next_event(&mut self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        if self.cstate.get(self.their_role_val) == State::Error {
            return Err(remote_protocol_error(
                py,
                "Can't receive data when peer state is ERROR",
                400,
            ));
        }
        match self.next_event_inner(py) {
            Ok(ev) => Ok(ev),
            Err(err) => {
                let old_our = self.cstate.get(self.our_role_val);
                let old_their = self.cstate.get(self.their_role_val);
                self.cstate.process_error(self.their_role_val);
                self.respond_to_state_changes(old_our, old_their, false, 0, None);

                let exc_val = err.value(py);
                if let Ok(m) = py.import("ph11._exceptions") {
                    if let Ok(local_cls) = m.getattr("LocalProtocolError") {
                        if exc_val.is_instance(&local_cls).unwrap_or(false) {
                            let hint: u16 = exc_val
                                .getattr("error_status_hint")
                                .and_then(|v| v.extract())
                                .unwrap_or(400);
                            let msg_str = exc_val
                                .str()
                                .map(|s| s.to_string_lossy().into_owned())
                                .unwrap_or_default();
                            return Err(remote_protocol_error(py, &msg_str, hint));
                        }
                    }
                }
                Err(err)
            }
        }
    }

    fn send(&mut self, py: Python<'_>, event: &Bound<'_, PyAny>) -> PyResult<Option<Py<PyAny>>> {
        self.send_internal(py, event, false)
    }

    fn send_with_data_passthrough(
        &mut self,
        py: Python<'_>,
        event: &Bound<'_, PyAny>,
    ) -> PyResult<Option<Py<PyAny>>> {
        self.send_internal(py, event, true)
    }

    fn send_failed(&mut self) {
        let old_our = self.cstate.get(self.our_role_val);
        let old_their = self.cstate.get(self.their_role_val);
        self.cstate.process_error(self.our_role_val);
        self.respond_to_state_changes(old_our, old_their, false, 0, None);
    }
}
