use pyo3::PyErr;
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;

use crate::constants::{
    STAGE_CLEARANCE, STAGE_INITIAL, STAGE_INTERACTION, STAGE_ORCHESTRATOR, STAGE_PROBES,
    STAGE_UNKNOWN,
};

create_exception!(cfsolve, CfSolveError, PyException);
create_exception!(cfsolve, ConfigError, CfSolveError);
create_exception!(cfsolve, NetworkError, CfSolveError);
create_exception!(cfsolve, BlockedError, CfSolveError);
create_exception!(cfsolve, ChallengedError, CfSolveError);
create_exception!(cfsolve, NotChallengedError, CfSolveError);
create_exception!(cfsolve, RejectedError, CfSolveError);
create_exception!(cfsolve, SinkError, CfSolveError);
create_exception!(cfsolve, UnsupportedError, CfSolveError);

pub fn stage_name(stage: cfsolve::Stage) -> &'static str {
    match stage {
        cfsolve::Stage::Initial => STAGE_INITIAL,
        cfsolve::Stage::Probes => STAGE_PROBES,
        cfsolve::Stage::Interaction => STAGE_INTERACTION,
        cfsolve::Stage::Orchestrator => STAGE_ORCHESTRATOR,
        cfsolve::Stage::Clearance => STAGE_CLEARANCE,
        _ => STAGE_UNKNOWN,
    }
}

pub fn to_py_err(py: Python<'_>, error: cfsolve::Error) -> PyErr {
    // Extract transport_error_kind before matching to avoid borrow issues
    let transport_kind: Option<String> = match &error {
        cfsolve::Error::Network { kind, .. } => Some(kind.as_str().to_owned()),
        _ => None,
    };

    match error {
        cfsolve::Error::Config(_) => {
            ConfigError::new_err(format!("{:#}", anyhow::Error::new(error)))
        }
        cfsolve::Error::Network { .. } => {
            let err = NetworkError::new_err(format!("{:#}", anyhow::Error::new(error)));
            if let Some(kind) = transport_kind {
                let _ = err.value(py).setattr("transport_error_kind", kind);
            }
            err
        }
        cfsolve::Error::Blocked { status } => {
            let status = status.as_u16();
            let err = BlockedError::new_err(error.to_string());
            let _ = err.value(py).setattr("status", status);
            err
        }
        cfsolve::Error::Challenged { status } => {
            let status = status.as_u16();
            let err = ChallengedError::new_err(error.to_string());
            let _ = err.value(py).setattr("status", status);
            err
        }
        cfsolve::Error::NotChallenged => NotChallengedError::new_err(error.to_string()),
        cfsolve::Error::Rejected { stage, .. } => {
            let stage = stage_name(stage);
            let err = RejectedError::new_err(format!("{:#}", anyhow::Error::new(error)));
            let _ = err.value(py).setattr("stage", stage);
            err
        }
        cfsolve::Error::Sink(_) => SinkError::new_err(format!("{:#}", anyhow::Error::new(error))),
        cfsolve::Error::Unsupported(_) => {
            UnsupportedError::new_err(format!("{:#}", anyhow::Error::new(error)))
        }
        _ => CfSolveError::new_err(format!("{:#}", anyhow::Error::new(error))),
    }
}
