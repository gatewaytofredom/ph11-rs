//! HTTP/1.1 Event types (Request, InformationalResponse, Response, Data, EndOfMessage, ConnectionClosed).

use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyInt};

use crate::errors::local_protocol_error;
use crate::headers::{bytesify_to_vec, Headers};
use crate::simd::{validate_token, validate_vchar};

#[pyclass(module = "ph11._ph11", subclass)]
pub struct Event;

#[pymethods]
impl Event {
    #[new]
    fn py_new() -> Self {
        Self
    }
}

#[pyclass(module = "ph11._ph11", extends = Event)]
#[derive(Debug)]
pub struct Request {
    pub method_bytes: Vec<u8>,
    pub target_bytes: Vec<u8>,
    pub http_version_bytes: Vec<u8>,
    pub headers_val: Py<Headers>,
}

impl Request {
    pub fn from_parts(
        py: Python<'_>,
        method: Vec<u8>,
        target: Vec<u8>,
        http_version: Vec<u8>,
        headers: Headers,
    ) -> PyResult<Self> {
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
        if !validate_token(&method) {
            return Err(local_protocol_error(py, "Illegal method characters", 400));
        }
        if !validate_vchar(&target) {
            return Err(local_protocol_error(py, "Illegal target characters", 400));
        }
        let headers_py = Py::new(py, headers)?;
        Ok(Self {
            method_bytes: method,
            target_bytes: target,
            http_version_bytes: http_version,
            headers_val: headers_py,
        })
    }
}

#[pymethods]
impl Request {
    #[classattr]
    #[allow(non_upper_case_globals)]
    fn __hash__(py: Python<'_>) -> Py<PyAny> {
        py.None()
    }

    #[new]
    #[pyo3(signature = (*, method, headers, target, http_version=None, _parsed=false))]
    fn py_new(
        py: Python<'_>,
        method: &Bound<'_, PyAny>,
        headers: &Bound<'_, PyAny>,
        target: &Bound<'_, PyAny>,
        http_version: Option<&Bound<'_, PyAny>>,
        _parsed: bool,
    ) -> PyResult<(Self, Event)> {
        let headers_obj = Headers::from_py(py, headers, _parsed)?;
        let method_bytes = bytesify_to_vec(py, method)?;
        let target_bytes = bytesify_to_vec(py, target)?;
        let http_version_bytes = match http_version {
            Some(v) => bytesify_to_vec(py, v)?,
            None => b"1.1".to_vec(),
        };
        let req = Self::from_parts(
            py,
            method_bytes,
            target_bytes,
            http_version_bytes,
            headers_obj,
        )?;
        Ok((req, Event))
    }

    #[getter]
    fn method<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.method_bytes)
    }

    #[getter]
    fn target<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.target_bytes)
    }

    #[getter]
    fn http_version<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.http_version_bytes)
    }

    #[getter]
    fn headers(&self, py: Python<'_>) -> Py<Headers> {
        self.headers_val.clone_ref(py)
    }

    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> bool {
        if let Ok(o) = other.cast::<Request>() {
            let ob = o.borrow();
            return self.method_bytes == ob.method_bytes
                && self.target_bytes == ob.target_bytes
                && self.http_version_bytes == ob.http_version_bytes
                && self.headers_val.borrow(py).items == ob.headers_val.borrow(py).items;
        }
        false
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let m = PyBytes::new(py, &self.method_bytes).repr()?;
        let t = PyBytes::new(py, &self.target_bytes).repr()?;
        let h = self.headers_val.bind(py).repr()?;
        let v = PyBytes::new(py, &self.http_version_bytes).repr()?;
        Ok(format!(
            "Request(method={}, target={}, headers={}, http_version={})",
            m.to_cow()?,
            t.to_cow()?,
            h.to_cow()?,
            v.to_cow()?
        ))
    }
}

#[pyclass(module = "ph11._ph11", extends = Event)]
#[derive(Debug)]
pub struct InformationalResponse {
    pub status_code_val: i64,
    pub headers_val: Py<Headers>,
    pub http_version_bytes: Vec<u8>,
    pub reason_bytes: Vec<u8>,
}

#[pymethods]
impl InformationalResponse {
    #[classattr]
    #[allow(non_upper_case_globals)]
    fn __hash__(py: Python<'_>) -> Py<PyAny> {
        py.None()
    }

    #[new]
    #[pyo3(signature = (*, headers, status_code, http_version=None, reason=None, _parsed=false))]
    fn py_new(
        py: Python<'_>,
        headers: &Bound<'_, PyAny>,
        status_code: &Bound<'_, PyAny>,
        http_version: Option<&Bound<'_, PyAny>>,
        reason: Option<&Bound<'_, PyAny>>,
        _parsed: bool,
    ) -> PyResult<(Self, Event)> {
        let headers_obj = Headers::from_py(py, headers, _parsed)?;
        let reason_bytes = match reason {
            Some(r) => bytesify_to_vec(py, r)?,
            None => Vec::new(),
        };
        let http_version_bytes = match http_version {
            Some(v) => bytesify_to_vec(py, v)?,
            None => b"1.1".to_vec(),
        };
        if !status_code.is_instance_of::<PyInt>() || status_code.is_instance_of::<PyBool>() {
            return Err(local_protocol_error(py, "status code must be integer", 400));
        }
        let code: i64 = status_code.extract()?;
        if !(100..200).contains(&code) {
            return Err(local_protocol_error(
                py,
                &format!(
                    "InformationalResponse status_code should be in range [100, 200), not {}",
                    code
                ),
                400,
            ));
        }
        Ok((
            Self {
                status_code_val: code,
                headers_val: Py::new(py, headers_obj)?,
                http_version_bytes,
                reason_bytes,
            },
            Event,
        ))
    }

    #[getter]
    fn status_code(&self) -> i64 {
        self.status_code_val
    }

    #[getter]
    fn headers(&self, py: Python<'_>) -> Py<Headers> {
        self.headers_val.clone_ref(py)
    }

    #[getter]
    fn http_version<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.http_version_bytes)
    }

    #[getter]
    fn reason<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.reason_bytes)
    }

    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> bool {
        if let Ok(o) = other.cast::<InformationalResponse>() {
            let ob = o.borrow();
            return self.status_code_val == ob.status_code_val
                && self.http_version_bytes == ob.http_version_bytes
                && self.reason_bytes == ob.reason_bytes
                && self.headers_val.borrow(py).items == ob.headers_val.borrow(py).items;
        }
        false
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let h = self.headers_val.bind(py).repr()?;
        let v = PyBytes::new(py, &self.http_version_bytes).repr()?;
        let r = PyBytes::new(py, &self.reason_bytes).repr()?;
        Ok(format!(
            "InformationalResponse(status_code={}, headers={}, http_version={}, reason={})",
            self.status_code_val,
            h.to_cow()?,
            v.to_cow()?,
            r.to_cow()?
        ))
    }
}

#[pyclass(module = "ph11._ph11", extends = Event)]
#[derive(Debug)]
pub struct Response {
    pub status_code_val: i64,
    pub headers_val: Py<Headers>,
    pub http_version_bytes: Vec<u8>,
    pub reason_bytes: Vec<u8>,
}

#[pymethods]
impl Response {
    #[classattr]
    #[allow(non_upper_case_globals)]
    fn __hash__(py: Python<'_>) -> Py<PyAny> {
        py.None()
    }

    #[new]
    #[pyo3(signature = (*, headers, status_code, http_version=None, reason=None, _parsed=false))]
    fn py_new(
        py: Python<'_>,
        headers: &Bound<'_, PyAny>,
        status_code: &Bound<'_, PyAny>,
        http_version: Option<&Bound<'_, PyAny>>,
        reason: Option<&Bound<'_, PyAny>>,
        _parsed: bool,
    ) -> PyResult<(Self, Event)> {
        let headers_obj = Headers::from_py(py, headers, _parsed)?;
        let reason_bytes = match reason {
            Some(r) => bytesify_to_vec(py, r)?,
            None => Vec::new(),
        };
        let http_version_bytes = match http_version {
            Some(v) => bytesify_to_vec(py, v)?,
            None => b"1.1".to_vec(),
        };
        if !status_code.is_instance_of::<PyInt>() || status_code.is_instance_of::<PyBool>() {
            return Err(local_protocol_error(py, "status code must be integer", 400));
        }
        let code: i64 = status_code.extract()?;
        if !(200..1000).contains(&code) {
            return Err(local_protocol_error(
                py,
                &format!(
                    "Response status_code should be in range [200, 1000), not {}",
                    code
                ),
                400,
            ));
        }
        Ok((
            Self {
                status_code_val: code,
                headers_val: Py::new(py, headers_obj)?,
                http_version_bytes,
                reason_bytes,
            },
            Event,
        ))
    }

    #[getter]
    fn status_code(&self) -> i64 {
        self.status_code_val
    }

    #[getter]
    fn headers(&self, py: Python<'_>) -> Py<Headers> {
        self.headers_val.clone_ref(py)
    }

    #[getter]
    fn http_version<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.http_version_bytes)
    }

    #[getter]
    fn reason<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.reason_bytes)
    }

    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> bool {
        if let Ok(o) = other.cast::<Response>() {
            let ob = o.borrow();
            return self.status_code_val == ob.status_code_val
                && self.http_version_bytes == ob.http_version_bytes
                && self.reason_bytes == ob.reason_bytes
                && self.headers_val.borrow(py).items == ob.headers_val.borrow(py).items;
        }
        false
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let h = self.headers_val.bind(py).repr()?;
        let v = PyBytes::new(py, &self.http_version_bytes).repr()?;
        let r = PyBytes::new(py, &self.reason_bytes).repr()?;
        Ok(format!(
            "Response(status_code={}, headers={}, http_version={}, reason={})",
            self.status_code_val,
            h.to_cow()?,
            v.to_cow()?,
            r.to_cow()?
        ))
    }
}

#[pyclass(module = "ph11._ph11", extends = Event)]
#[derive(Debug)]
pub struct Data {
    pub data_obj: Py<PyAny>,
    pub chunk_start_val: bool,
    pub chunk_end_val: bool,
}

#[pymethods]
impl Data {
    #[classattr]
    #[allow(non_upper_case_globals)]
    fn __hash__(py: Python<'_>) -> Py<PyAny> {
        py.None()
    }

    #[new]
    #[pyo3(signature = (data, chunk_start=false, chunk_end=false))]
    fn py_new(data: Py<PyAny>, chunk_start: bool, chunk_end: bool) -> (Self, Event) {
        (
            Self {
                data_obj: data,
                chunk_start_val: chunk_start,
                chunk_end_val: chunk_end,
            },
            Event,
        )
    }

    #[getter]
    fn data(&self, py: Python<'_>) -> Py<PyAny> {
        self.data_obj.clone_ref(py)
    }

    #[getter]
    fn chunk_start(&self) -> bool {
        self.chunk_start_val
    }

    #[getter]
    fn chunk_end(&self) -> bool {
        self.chunk_end_val
    }

    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> PyResult<bool> {
        if let Ok(o) = other.cast::<Data>() {
            let ob = o.borrow();
            if self.chunk_start_val != ob.chunk_start_val || self.chunk_end_val != ob.chunk_end_val
            {
                return Ok(false);
            }
            return self.data_obj.bind(py).eq(ob.data_obj.bind(py));
        }
        Ok(false)
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let d = self.data_obj.bind(py).repr()?;
        Ok(format!(
            "Data(data={}, chunk_start={}, chunk_end={})",
            d.to_cow()?,
            if self.chunk_start_val {
                "True"
            } else {
                "False"
            },
            if self.chunk_end_val { "True" } else { "False" }
        ))
    }
}

#[pyclass(module = "ph11._ph11", extends = Event)]
#[derive(Debug)]
pub struct EndOfMessage {
    pub headers_val: Py<Headers>,
}

#[pymethods]
impl EndOfMessage {
    #[classattr]
    #[allow(non_upper_case_globals)]
    fn __hash__(py: Python<'_>) -> Py<PyAny> {
        py.None()
    }

    #[new]
    #[pyo3(signature = (*, headers=None, _parsed=false))]
    fn py_new(
        py: Python<'_>,
        headers: Option<&Bound<'_, PyAny>>,
        _parsed: bool,
    ) -> PyResult<(Self, Event)> {
        let headers_obj = match headers {
            None => Headers::empty(),
            Some(h) if h.is_none() => Headers::empty(),
            Some(h) => Headers::from_py(py, h, _parsed)?,
        };
        Ok((
            Self {
                headers_val: Py::new(py, headers_obj)?,
            },
            Event,
        ))
    }

    #[getter]
    fn headers(&self, py: Python<'_>) -> Py<Headers> {
        self.headers_val.clone_ref(py)
    }

    fn __eq__(&self, py: Python<'_>, other: &Bound<'_, PyAny>) -> bool {
        if let Ok(o) = other.cast::<EndOfMessage>() {
            return self.headers_val.borrow(py).items == o.borrow().headers_val.borrow(py).items;
        }
        false
    }

    fn __repr__(&self, py: Python<'_>) -> PyResult<String> {
        let h = self.headers_val.bind(py).repr()?;
        Ok(format!("EndOfMessage(headers={})", h.to_cow()?))
    }
}

#[pyclass(module = "ph11._ph11", extends = Event)]
#[derive(Debug)]
pub struct ConnectionClosed;

#[pymethods]
impl ConnectionClosed {
    #[new]
    fn py_new() -> (Self, Event) {
        (Self, Event)
    }

    fn __eq__(&self, other: &Bound<'_, PyAny>) -> bool {
        other.cast::<ConnectionClosed>().is_ok()
    }

    fn __hash__(&self) -> isize {
        0
    }

    fn __repr__(&self) -> &'static str {
        "ConnectionClosed()"
    }
}
