#![forbid(unsafe_code)]

#[cfg(any(test, not(feature = "test-admission")))]
mod admission;
#[cfg(feature = "test-admission")]
mod admission_test;
pub mod boot;
pub mod embedded;
mod live_rights;
mod migrate;
pub use migrate::{KdcDirState, inspect_dir};
#[cfg(any(test, not(feature = "test-admission")))]
mod otp;
mod policy;
pub mod rights;
mod rotate;
mod seam;
