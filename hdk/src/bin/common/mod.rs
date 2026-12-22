//! The host selects the test node rules independently of peer-supplied data.
use anyhow::{Context, Result};
use hdk::p2mr::Target;
use std::env::{self, VarError};

pub fn target() -> Result<Target> {
    match env::var("HDK_TARGET") {
        Ok(value) => value.parse().context("invalid HDK_TARGET"),
        Err(VarError::NotPresent) => Ok(Target::Shrincsnet),
        Err(error) => Err(error).context("invalid HDK_TARGET"),
    }
}
