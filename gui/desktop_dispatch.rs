//! Substituted only in the explicitly staged Linux GUI build.
use std::{error::Error, path::Path};

pub(super) const INTEGRATED: bool = true;

pub(super) fn launch(port: u16, open_setup: Option<&Path>) -> Result<(), Box<dyn Error>> {
    soulsteads_platform_desktop_preview::run_product_app("gateway", Some(port), open_setup)
        .map_err(|_| "Could not open the native Gateway console. Check your Linux graphical session and running Gateway.".into())
}
