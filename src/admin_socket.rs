use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
};
use tokio::net::{UnixListener, UnixStream};

/// Only the gateway owner may write this directory. A trusted ingress process
/// can connect using its group membership and a read-only directory mount.
pub(crate) async fn bind(path: &Path) -> io::Result<UnixListener> {
    let parent = path
        .parent()
        .filter(|_| path.is_absolute())
        .ok_or_else(|| io::Error::other("admin socket needs an absolute path"))?;
    let dir = fs::symlink_metadata(parent)?;
    if !dir.is_dir() || dir.permissions().mode() & 0o027 != 0 {
        return Err(io::Error::other(
            "admin socket directory must be private (0700 or 0750)",
        ));
    }
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => match UnixStream::connect(path).await {
            Err(err) if err.kind() == io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "admin socket already in use",
                ));
            }
        },
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "admin socket path already occupied",
            ));
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => (),
        Err(err) => return Err(err),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    Ok(listener)
}

pub(crate) async fn serve(path: Option<PathBuf>, admin: axum::Router) -> io::Result<()> {
    let Some(path) = path else {
        return std::future::pending().await;
    };
    axum::serve(bind(&path).await?, admin).await
}
