//! Error helpers for raising h11-compatible LocalProtocolError and RemoteProtocolError.

use pyo3::prelude::*;

pub fn local_protocol_error(py: Python<'_>, msg: &str, error_status_hint: u16) -> PyErr {
    match py.import("ph11._exceptions") {
        Ok(m) => match m.getattr("LocalProtocolError") {
            Ok(cls) => match cls.call1((msg, error_status_hint)) {
                Ok(exc) => PyErr::from_value(exc),
                Err(e) => e,
            },
            Err(e) => e,
        },
        Err(e) => e,
    }
}

pub fn remote_protocol_error(py: Python<'_>, msg: &str, error_status_hint: u16) -> PyErr {
    match py.import("ph11._exceptions") {
        Ok(m) => match m.getattr("RemoteProtocolError") {
            Ok(cls) => match cls.call1((msg, error_status_hint)) {
                Ok(exc) => PyErr::from_value(exc),
                Err(e) => e,
            },
            Err(e) => e,
        },
        Err(e) => e,
    }
}
