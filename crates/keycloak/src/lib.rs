#![forbid(unsafe_code)]
pub mod client;
pub mod config;
pub mod description;

pub use client::{KeycloakClient, validate_keycloak_url};
pub use config::{KeycloakConfig, KeycloakSettings, admin_password, checked_hosts};
pub use description::{PushSettings, web_client_address};
