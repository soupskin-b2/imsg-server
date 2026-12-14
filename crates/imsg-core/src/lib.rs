//! Reusable Apple iMessage + Google RCS (Tachygram/MLS/Scytale) protocol engine.
//!
//! Compiles identically for the Linux/Windows `imsg-server` bridge and for on-device Android
//! native execution (`libimsg_core.so` on Sonim XP3800).

pub mod apple;
pub mod body;
pub mod fairplay;
pub mod media;
pub mod proto;
pub mod rcs;
pub mod router;
pub mod sink;
pub mod state;
