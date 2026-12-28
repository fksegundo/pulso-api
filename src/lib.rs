//! pulso-api — API HTTP multi-conta para WhatsApp (estilo Evolution API).

pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod instance;
pub mod manager;
pub mod openapi;
pub mod routes;
pub mod state;
pub mod webhook;

pub use state::{build_router, AppState};
