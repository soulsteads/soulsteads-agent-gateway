//! Headless app guidance; no service or sibling executable is started.
use std::{error::Error, path::Path};

pub(super) const INTEGRATED: bool = false;

pub(super) fn launch(port: u16, open_setup: Option<&Path>) -> Result<(), Box<dyn Error>> {
    println!("Native desktop is not included in this headless build.");
    println!("Browser URL when Gateway console is running: http://127.0.0.1:{port}/console");
    if let Some(path) = open_setup {
        println!("Private setup launcher: {}", path.display());
    }
    Ok(())
}
