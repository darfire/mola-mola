//! Built-in protocol dissectors, implemented on the traits in `mola-core`.

use mola_core::Registry;

/// A registry with every built-in protocol. There are none yet.
pub fn registry() -> Registry {
    Registry::new()
}
