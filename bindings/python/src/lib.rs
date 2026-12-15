mod browser;
mod capture;
mod constants;
mod convert;
mod errors;
mod runtime;
mod sink;
mod types;

use pyo3::prelude::*;

use crate::browser::PyBrowser;
use crate::capture::{PyCaptureProxy, generate_profile};
use crate::errors::{
    BlockedError, CfSolveError, ChallengedError, ConfigError, NetworkError, NotChallengedError,
    RejectedError, SinkError, UnsupportedError,
};
use crate::types::{
    PyClearance, PyCookie, PyFetchedPage, PyGetResponse, PyOptions, PyOutcome, PyPageDocument, PyWidget,
};

#[pymodule]
fn _native(py: Python<'_>, module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_class::<PyBrowser>()?;
    module.add_class::<PyCaptureProxy>()?;
    module.add_class::<PyOptions>()?;
    module.add_class::<PyWidget>()?;
    module.add_class::<PyFetchedPage>()?;
    module.add_class::<PyCookie>()?;
    module.add_class::<PyPageDocument>()?;
    module.add_class::<PyClearance>()?;
    module.add_class::<PyGetResponse>()?;
    module.add_class::<PyOutcome>()?;
    module.add_function(wrap_pyfunction!(generate_profile, module)?)?;

    module.add("CfSolveError", py.get_type::<CfSolveError>())?;
    module.add("ConfigError", py.get_type::<ConfigError>())?;
    module.add("NetworkError", py.get_type::<NetworkError>())?;
    module.add("BlockedError", py.get_type::<BlockedError>())?;
    module.add("ChallengedError", py.get_type::<ChallengedError>())?;
    module.add("NotChallengedError", py.get_type::<NotChallengedError>())?;
    module.add("RejectedError", py.get_type::<RejectedError>())?;
    module.add("SinkError", py.get_type::<SinkError>())?;
    module.add("UnsupportedError", py.get_type::<UnsupportedError>())?;
    Ok(())
}
