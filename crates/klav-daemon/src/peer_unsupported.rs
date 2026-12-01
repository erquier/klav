//! The terminal's identity, where `klavd` can't read it yet.

/// This process's terminal: unknown here.
pub fn own_terminal() -> Option<u64> {
    None
}

/// A terminal's name: unknown here.
pub fn terminal_name(_device: u64) -> Option<String> {
    None
}
