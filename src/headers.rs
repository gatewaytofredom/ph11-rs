//! HTTP/1.1 Headers container, normalization, and validation.

use pyo3::exceptions::PyIndexError;
use pyo3::prelude::*;
use pyo3::types::{PyByteArray, PyBytes, PyInt, PyList, PySlice, PyString, PyTuple};

use crate::errors::local_protocol_error;
use crate::simd::{ascii_lowercase, validate_field_value, validate_token};

pub const CONTENT_LENGTH_MAX_DIGITS: usize = 20;

/// Convert a Python `bytes | str | bytearray | memoryview` into `Vec<u8>`,
/// matching `h11._util.bytesify`.
pub fn bytesify_to_vec(py: Python<'_>, obj: &Bound<'_, PyAny>) -> PyResult<Vec<u8>> {
    if let Ok(b) = obj.cast::<PyBytes>() {
        return Ok(b.as_bytes().to_vec());
    }
    if let Ok(s) = obj.cast::<PyString>() {
        let cow = s.to_cow()?;
        if cow.is_ascii() {
            return Ok(cow.as_bytes().to_vec());
        }
        // Delegate to Python str.encode("ascii") for exact UnicodeEncodeError details.
        let encoded = s.call_method1("encode", ("ascii",))?;
        let b = encoded.cast::<PyBytes>()?;
        return Ok(b.as_bytes().to_vec());
    }
    if obj.is_instance_of::<PyInt>() {
        return Err(pyo3::exceptions::PyTypeError::new_err(
            "expected bytes-like object, not int",
        ));
    }
    if let Ok(ba) = obj.cast::<PyByteArray>() {
        return Ok(ba.to_vec());
    }
    let builtins = py.import("builtins")?;
    let b_obj = builtins.getattr("bytes")?.call1((obj,))?;
    let b = b_obj.cast::<PyBytes>()?;
    Ok(b.as_bytes().to_vec())
}

#[inline]
fn trim_ascii_ows(mut b: &[u8]) -> &[u8] {
    // Matches bytes.strip() for ASCII whitespace (\t, \n, \x0b, \x0c, \r, ' ')
    while let Some(&first) = b.first() {
        if matches!(first, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            b = &b[1..];
        } else {
            break;
        }
    }
    while let Some(&last) = b.last() {
        if matches!(last, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            b = &b[..b.len() - 1];
        } else {
            break;
        }
    }
    b
}

#[inline]
fn title_case_header_name(lower_name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(lower_name.len());
    let mut prev_alpha = false;
    for &b in lower_name {
        if b.is_ascii_alphabetic() {
            if prev_alpha {
                out.push(b.to_ascii_lowercase());
            } else {
                out.push(b.to_ascii_uppercase());
            }
            prev_alpha = true;
        } else {
            out.push(b);
            prev_alpha = false;
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderItem {
    pub raw_name: Vec<u8>,
    pub lower_name: Vec<u8>,
    pub value: Vec<u8>,
}

#[pyclass(module = "ph11._ph11", sequence, skip_from_py_object)]
#[derive(Clone, Debug)]
pub struct Headers {
    pub items: Vec<HeaderItem>,
}

impl Headers {
    pub fn empty() -> Self {
        Self { items: Vec::new() }
    }

    pub fn from_raw_pairs(
        py: Python<'_>,
        pairs: Vec<(Vec<u8>, Vec<u8>)>,
        parsed: bool,
    ) -> PyResult<Self> {
        let mut items = Vec::with_capacity(pairs.len());
        let mut seen_content_length: Option<Vec<u8>> = None;
        let mut saw_transfer_encoding = false;

        for (raw_name, mut value) in pairs {
            if !parsed {
                if !validate_token(&raw_name) {
                    let r = PyBytes::new(py, &raw_name).repr()?;
                    return Err(local_protocol_error(
                        py,
                        &format!("Illegal header name {}", r.to_cow()?),
                        400,
                    ));
                }
                if !validate_field_value(&value) {
                    let r = PyBytes::new(py, &value).repr()?;
                    return Err(local_protocol_error(
                        py,
                        &format!("Illegal header value {}", r.to_cow()?),
                        400,
                    ));
                }
            }
            let lower_name = ascii_lowercase(&raw_name);
            if lower_name == b"content-length" {
                let mut first_len: Option<&[u8]> = None;
                for part in value.split(|&b| b == b',') {
                    let trimmed = trim_ascii_ows(part);
                    match first_len {
                        None => first_len = Some(trimmed),
                        Some(prev) if prev != trimmed => {
                            return Err(local_protocol_error(
                                py,
                                "conflicting Content-Length headers",
                                400,
                            ));
                        }
                        _ => {}
                    }
                }
                let cl_val = first_len.unwrap_or(b"").to_vec();
                if cl_val.is_empty()
                    || !cl_val.iter().all(|b| b.is_ascii_digit())
                    || cl_val.len() > CONTENT_LENGTH_MAX_DIGITS
                {
                    return Err(local_protocol_error(py, "bad Content-Length", 400));
                }
                match &seen_content_length {
                    None => {
                        seen_content_length = Some(cl_val.clone());
                        items.push(HeaderItem {
                            raw_name,
                            lower_name,
                            value: cl_val,
                        });
                    }
                    Some(prev) if prev != &cl_val => {
                        return Err(local_protocol_error(
                            py,
                            "conflicting Content-Length headers",
                            400,
                        ));
                    }
                    Some(_) => {}
                }
            } else if lower_name == b"transfer-encoding" {
                if saw_transfer_encoding {
                    return Err(local_protocol_error(
                        py,
                        "multiple Transfer-Encoding headers",
                        501,
                    ));
                }
                value = ascii_lowercase(&value);
                if value != b"chunked" {
                    return Err(local_protocol_error(
                        py,
                        "Only Transfer-Encoding: chunked is supported",
                        501,
                    ));
                }
                saw_transfer_encoding = true;
                items.push(HeaderItem {
                    raw_name,
                    lower_name,
                    value,
                });
            } else {
                items.push(HeaderItem {
                    raw_name,
                    lower_name,
                    value,
                });
            }
        }
        Ok(Self { items })
    }

    pub fn from_py(py: Python<'_>, headers_obj: &Bound<'_, PyAny>, parsed: bool) -> PyResult<Self> {
        if let Ok(h) = headers_obj.cast::<Headers>() {
            return Ok(h.borrow().clone());
        }
        let mut pairs = Vec::new();
        if let Ok(list) = headers_obj.cast::<PyList>() {
            pairs.reserve(list.len());
            for item in list.iter() {
                let (n_obj, v_obj) = extract_pair(&item)?;
                let n = bytesify_to_vec(py, &n_obj)?;
                let v = bytesify_to_vec(py, &v_obj)?;
                pairs.push((n, v));
            }
        } else {
            for item_res in headers_obj.try_iter()? {
                let item = item_res?;
                let (n_obj, v_obj) = extract_pair(&item)?;
                let n = bytesify_to_vec(py, &n_obj)?;
                let v = bytesify_to_vec(py, &v_obj)?;
                pairs.push((n, v));
            }
        }
        Self::from_raw_pairs(py, pairs, parsed)
    }

    pub fn get_comma_header(&self, lower_name: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for item in &self.items {
            if item.lower_name == lower_name {
                let lower_val = ascii_lowercase(&item.value);
                for part in lower_val.split(|&b| b == b',') {
                    let trimmed = trim_ascii_ows(part);
                    if !trimmed.is_empty() {
                        out.push(trimmed.to_vec());
                    }
                }
            }
        }
        out
    }

    pub fn set_comma_header(
        &self,
        py: Python<'_>,
        lower_name: &[u8],
        new_values: &[Vec<u8>],
    ) -> PyResult<Self> {
        let mut pairs = Vec::with_capacity(self.items.len() + new_values.len());
        for item in &self.items {
            if item.lower_name != lower_name {
                pairs.push((item.raw_name.clone(), item.value.clone()));
            }
        }
        let titled = title_case_header_name(lower_name);
        for val in new_values {
            pairs.push((titled.clone(), val.clone()));
        }
        Self::from_raw_pairs(py, pairs, false)
    }

    pub fn has_host_count(&self) -> usize {
        self.items
            .iter()
            .filter(|item| item.lower_name == b"host")
            .count()
    }
}

fn extract_pair<'py>(item: &Bound<'py, PyAny>) -> PyResult<(Bound<'py, PyAny>, Bound<'py, PyAny>)> {
    if let Ok(tup) = item.cast::<PyTuple>() {
        if tup.len() == 2 {
            return Ok((tup.get_item(0)?, tup.get_item(1)?));
        }
    }
    let mut it = item.try_iter()?;
    let first = it
        .next()
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("not enough values to unpack"))??;
    let second = it
        .next()
        .ok_or_else(|| pyo3::exceptions::PyValueError::new_err("not enough values to unpack"))??;
    if it.next().is_some() {
        return Err(pyo3::exceptions::PyValueError::new_err(
            "too many values to unpack (expected 2)",
        ));
    }
    Ok((first, second))
}

#[pymethods]
impl Headers {
    #[new]
    fn py_new(py: Python<'_>, full_items: &Bound<'_, PyAny>) -> PyResult<Self> {
        let mut items = Vec::new();
        for item_res in full_items.try_iter()? {
            let item = item_res?;
            let tup = item.cast::<PyTuple>()?;
            if tup.len() != 3 {
                return Err(pyo3::exceptions::PyValueError::new_err(
                    "expected 3-tuple (raw_name, lower_name, value)",
                ));
            }
            let raw_name = bytesify_to_vec(py, &tup.get_item(0)?)?;
            let lower_name = bytesify_to_vec(py, &tup.get_item(1)?)?;
            let value = bytesify_to_vec(py, &tup.get_item(2)?)?;
            items.push(HeaderItem {
                raw_name,
                lower_name,
                value,
            });
        }
        Ok(Self { items })
    }

    fn __len__(&self) -> usize {
        self.items.len()
    }

    fn __bool__(&self) -> bool {
        !self.items.is_empty()
    }

    fn __getitem__<'py>(
        &self,
        py: Python<'py>,
        idx: &Bound<'py, PyAny>,
    ) -> PyResult<Bound<'py, PyAny>> {
        if let Ok(slice) = idx.cast::<PySlice>() {
            let indices = slice.indices(self.items.len() as isize)?;
            let mut out = Vec::with_capacity(indices.slicelength);
            let mut cur = indices.start;
            for _ in 0..indices.slicelength {
                let item = &self.items[cur as usize];
                let tup = PyTuple::new(
                    py,
                    [
                        PyBytes::new(py, &item.lower_name),
                        PyBytes::new(py, &item.value),
                    ],
                )?;
                out.push(tup);
                cur += indices.step;
            }
            return Ok(PyList::new(py, out)?.into_any());
        }
        let mut index: isize = idx.extract()?;
        let len = self.items.len() as isize;
        if index < 0 {
            index += len;
        }
        if index < 0 || index >= len {
            return Err(PyIndexError::new_err("header index out of range"));
        }
        let item = &self.items[index as usize];
        let tup = PyTuple::new(
            py,
            [
                PyBytes::new(py, &item.lower_name),
                PyBytes::new(py, &item.value),
            ],
        )?;
        Ok(tup.into_any())
    }

    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        if let Ok(other_h) = other.cast::<Headers>() {
            let other_ref = other_h.borrow();
            if self.items.len() != other_ref.items.len() {
                return Ok(false);
            }
            return Ok(self
                .items
                .iter()
                .zip(other_ref.items.iter())
                .all(|(a, b)| a.lower_name == b.lower_name && a.value == b.value));
        }
        if let Ok(list) = other.cast::<PyList>() {
            if self.items.len() != list.len() {
                return Ok(false);
            }
            for (item, elem) in self.items.iter().zip(list.iter()) {
                let Ok((n_obj, v_obj)) = extract_pair(&elem) else {
                    return Ok(false);
                };
                let Ok(n_b) = n_obj.cast::<PyBytes>() else {
                    return Ok(false);
                };
                let Ok(v_b) = v_obj.cast::<PyBytes>() else {
                    return Ok(false);
                };
                if item.lower_name != n_b.as_bytes() || item.value != v_b.as_bytes() {
                    return Ok(false);
                }
            }
            return Ok(true);
        }
        let _ = py;
        Ok(false)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let pairs: Vec<_> = self
            .items
            .iter()
            .map(|item| {
                PyTuple::new(
                    py,
                    [
                        PyBytes::new(py, &item.lower_name),
                        PyBytes::new(py, &item.value),
                    ],
                )
            })
            .collect::<PyResult<_>>()?;
        let list_repr = PyList::new(py, pairs)?.repr()?;
        Ok(format!("<Headers({})>", list_repr.to_cow()?))
    }

    fn raw_items<'py>(&self, py: Python<'py>) -> PyResult<Bound<'py, PyList>> {
        let mut out = Vec::with_capacity(self.items.len());
        for item in &self.items {
            out.push(PyTuple::new(
                py,
                [
                    PyBytes::new(py, &item.raw_name),
                    PyBytes::new(py, &item.value),
                ],
            )?);
        }
        PyList::new(py, out)
    }
}

#[pyfunction]
#[pyo3(signature = (headers, _parsed=false))]
pub fn normalize_and_validate(
    py: Python<'_>,
    headers: &Bound<'_, PyAny>,
    _parsed: bool,
) -> PyResult<Headers> {
    Headers::from_py(py, headers, _parsed)
}
