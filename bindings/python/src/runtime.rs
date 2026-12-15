use std::future::Future;

use pyo3::prelude::*;

use crate::errors::to_py_err;

pub fn spawn_async<'py, F, T, M>(
    py: Python<'py>,
    future: F,
    map_ok: M,
) -> PyResult<Bound<'py, PyAny>>
where
    F: Future<Output = Result<T, cfsolve::Error>> + Send + 'static,
    T: Send + 'static,
    M: FnOnce(Python<'_>, T) -> PyResult<Py<PyAny>> + Send + 'static,
{
    pyo3_async_runtimes::tokio::future_into_py(py, async move {
        let output = future.await;
        Python::attach(|py| match output {
            Ok(value) => map_ok(py, value),
            Err(err) => Err(to_py_err(py, err)),
        })
    })
}
