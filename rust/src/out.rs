//! Output to stdout.

use std::io::{self, Write};

/// Writes to stdout. A reader that stopped early (`| head`) is normal, so that ends the run with
/// success; `println!` would panic there.
pub fn emit(text: &str) {
    let mut out = io::stdout().lock();
    if let Err(e) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        if e.kind() == io::ErrorKind::BrokenPipe {
            std::process::exit(0);
        }
        eprintln!("quarry: writing output: {e}");
        std::process::exit(1);
    }
}
