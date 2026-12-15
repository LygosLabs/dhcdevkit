//! Linux-only, ordered HDK frames over authenticated Unix streams.
//! Authenticate at both ends. Drop the connection on any error.

use crate::{Store, sender};
use anyhow::{Context, Result, ensure};
use hdk::{
    contract::{Accept, Sign, delivery::BackupAck},
    exchange::{Frame, Update},
    wire,
};
use rustix::{net::sockopt::socket_peercred, process::Uid};
use std::{io::Write, os::unix::net::UnixStream, time::Duration};

/// A connected peer whose kernel credentials matched a trusted live process.
pub struct Channel(UnixStream);

impl Channel {
    /// Supply the expected UID and PID from a trusted supervisor, never from the socket.
    pub fn authenticate(socket: UnixStream, uid: Uid, pid: u32, timeout: Duration) -> Result<Self> {
        let cred = socket_peercred(&socket)?;
        ensure!(
            cred.uid == uid && cred.pid.as_raw_pid() as u32 == pid,
            "unexpected peer credentials"
        );
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        Ok(Self(socket))
    }

    /// Read a canonical proposal before creating the lender store. No approval.
    pub fn offer(&mut self) -> Result<Vec<u8>> {
        wire::encode(&wire::read_offer(&mut self.0)?)
    }

    /// Send only a committed local message. Safe to repeat on a new channel.
    pub fn send(&mut self, store: &Store, slot: Frame) -> Result<()> {
        ensure!(sender(slot)? == store.role, "unexpected sender");
        self.0.write_all(&store.load()?.frame(slot)?)?;
        Ok(())
    }

    /// Read the expected remote frame with HDK's size and canonicality checks.
    /// The SQLite write lock is acquired only after receiving the full frame.
    pub fn receive(&mut self, store: &mut Store, slot: Frame) -> Result<Update> {
        ensure!(sender(slot)? != store.role, "unexpected sender");
        let bytes = if slot == Frame::Offer {
            self.offer()?
        } else {
            let id = store
                .load()?
                .snapshot()?
                .1
                .approved
                .context("local approval required")?;
            match slot {
                Frame::Accept => wire::encode(&wire::read::<Accept>(&mut self.0, id)?)?,
                Frame::Sign => wire::encode(&wire::read::<Sign>(&mut self.0, id)?)?,
                Frame::BackupAck(_) => wire::encode(&wire::read::<BackupAck>(&mut self.0, id)?)?,
                _ => anyhow::bail!("unexpected slot"),
            }
        };
        store.post(slot, &bytes)
    }
}
