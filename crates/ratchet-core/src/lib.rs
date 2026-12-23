//! ratchet-core: pure logic. No IO, clocks, environment or threads.
#![forbid(unsafe_code)]

pub mod action;
pub mod artifact;
pub mod branch;
pub mod freshness;
pub mod glob;
pub mod pattern;
pub mod render;
pub mod skill;
pub mod stop;
pub mod testoutput;
pub mod types;

pub use types::*;
