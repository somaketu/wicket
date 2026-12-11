//! Optional Python bindings (PyO3). Built only with `--features python`
//! (maturin). The pure-Rust core stays usable for fuzzing/CLI without a
//! Python interpreter anywhere in sight.


// ISSUE-020: clippy >= 1.100 flags `useless_conversion` on the *return-type*
// spans* of `#[pyfunction]`/`#[pymethods]` fns returning `PyResult<T>`. The
// conversion it complains about does not exist in this file - it lives in the
// wrapper glue that PyO3 0.22's macro generates, which clippy attributes to
// our signature spans. Suppressed here, not in lib.rs (the pure-Rust core must
// stay lint-strict).
#![allow(clippy::useless_conversion)]

use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;
use pyo3::types::PyDict;

use crate::{canonical_task_hash, chain_hash, ScopeDecision, ScopeEngine, ScopeSpec};

fn dict_from_decision(py: Python<'_>, d: ScopeDecision) -> PyResult<PyObject> {
    let dict = PyDict::new_bound(py);
    dict.set_item("allowed", d.allowed)?;
    dict.set_item("reason", d.reason)?;
    Ok(dict.into())
}

/// Engagement scope engine. All checks refuse (never throw) on malformed
/// targets; construction throws only on malformed scope configuration.
#[pyclass]
struct ScopeChecker {
    inner: ScopeEngine,
}

#[pymethods]
impl ScopeChecker {
    #[new]
    #[pyo3(signature = (include_cidrs, include_domains, exclude_cidrs, exclude_domains, allow_wildcard = false))]
    fn new(
        include_cidrs: Vec<String>,
        include_domains: Vec<String>,
        exclude_cidrs: Vec<String>,
        exclude_domains: Vec<String>,
        allow_wildcard: bool,
    ) -> PyResult<Self> {
        let spec = ScopeSpec {
            include_cidrs,
            include_domains,
            exclude_cidrs,
            exclude_domains,
            allow_wildcard,
        };
        Ok(Self {
            inner: ScopeEngine::new(spec)
                .map_err(|e| PyValueError::new_err(e.to_string()))?,
        })
    }

    /// Check a target that may be an IP or hostname. Returns
    /// {"allowed": bool, "reason": str}.
    fn check_host(&self, py: Python<'_>, host: &str) -> PyResult<PyObject> {
        dict_from_decision(py, self.inner.check_host(host))
    }
}

/// Approval-binding hash over exact execution parameters.
#[pyfunction]
fn task_hash(
    adapter: &str,
    target: &str,
    args: &Bound<'_, PyAny>,
    risk: &str,
) -> PyResult<String> {
    let value: serde_json::Value = pythonize::depythonize(args)
        .map_err(|e| PyValueError::new_err(format!("args not JSON-representable: {e}")))?;
    canonical_task_hash(adapter, target, &value, risk)
        .map_err(|e| PyValueError::new_err(e.to_string()))
}

/// Audit-chain hash: sha256(prev_hex + "\n" + entry_json).
#[pyfunction]
fn audit_chain_hash(prev_hex: &str, entry_json: &str) -> PyResult<String> {
    chain_hash(prev_hex, entry_json).map_err(|e| PyValueError::new_err(e.to_string()))
}

#[pymodule]
fn wicket_scope(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ScopeChecker>()?;
    m.add_function(wrap_pyfunction!(task_hash, m)?)?;
    m.add_function(wrap_pyfunction!(audit_chain_hash, m)?)?;
    m.add("GENESIS_HASH", crate::GENESIS_HASH)?;
    Ok(())
}
