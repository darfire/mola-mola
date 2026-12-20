//! Decryption for Mola-mola, with keys that the application supplies.
//!
//! So far, this has only the keys: a [`KeySource`] is where they come from, such as a
//! [`KeyLog`], the file that browsers and many other programs can write.

mod keylog;
mod keys;

pub use keylog::{KeyLog, KeyLogStats};
pub use keys::{KeySource, Secret, SecretKind};
