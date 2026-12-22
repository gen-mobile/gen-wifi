//! Joining a protected Wi-Fi network, without the radio.
//!
//! - `rsn` reads how a network says it is protected and picks the best way
//!   gen speaks. A network that is open, or protected by WEP or TKIP, gives
//!   an error, never a weaker connection.
//! - `handshake` is the station's half of the 4-way handshake: it proves to
//!   the access point that gen knows the key, checks that the access point
//!   does too, and gives each key to install exactly once.
//! - `crypto` turns a password into the network's key, and has the key
//!   derivations of IEEE 802.11 on RustCrypto's hashes and AES.
//!
//! Every byte of a frame is a stranger's until the handshake checked it.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod crypto;
pub mod handshake;
pub mod rsn;

/// What went wrong, in words for a person.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(pub &'static str);

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(self.0)
    }
}
