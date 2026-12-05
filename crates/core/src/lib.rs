//! Core of the OIDC IdP (`assay-core`).
//!
//! Provides DDD Domain / Application / Infrastructure plus the DB-backed settings and log foundation.
//! Per ADR-0007 (API/Web service split), dependencies on the DB and sqlx are concentrated in this crate.
//! Presentation (axum) and HTML screens live in `assay-api` / the future `assay-web`.

// Test code is outside the coding rules (tools/rules/check.py requires this exact list).
#![cfg_attr(
    test,
    allow(
        clippy::too_many_lines,
        clippy::excessive_nesting,
        clippy::too_many_arguments,
        clippy::fn_params_excessive_bools,
        clippy::struct_excessive_bools,
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

pub mod application;
pub mod config;
pub mod domain;
pub mod infrastructure;
pub mod metrics;
pub mod telemetry;
