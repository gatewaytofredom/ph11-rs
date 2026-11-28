//! ph11: Fast drop-in replacement for h11 HTTP/1.1 protocol parser.

use pyo3::prelude::*;

mod connection;
mod errors;
mod events;
mod headers;
mod parser;
mod simd;
mod state;

#[pymodule(gil_used = false)]
fn _ph11(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<headers::Headers>()?;
    m.add_class::<events::Event>()?;
    m.add_class::<events::Request>()?;
    m.add_class::<events::InformationalResponse>()?;
    m.add_class::<events::Response>()?;
    m.add_class::<events::Data>()?;
    m.add_class::<events::EndOfMessage>()?;
    m.add_class::<events::ConnectionClosed>()?;
    m.add_class::<connection::Connection>()?;
    m.add_function(wrap_pyfunction!(headers::normalize_and_validate, m)?)?;
    Ok(())
}
