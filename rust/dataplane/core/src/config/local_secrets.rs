//! Owner-only local secrets, separate from the readable routing configuration.
//! Locators are random identifiers, never filesystem paths. Directory-relative
//! operations keep a renamed directory or symlink from redirecting access.
//!
//! The store relies on unix owner and mode bits and on descriptor-relative
//! `openat`. Elsewhere (Windows) it is never available: a pasted credential
//! goes to the encrypted store instead, and a `${local:…}` reference fails.

use std::ffi::CString;
use std::fs::File;
#[cfg(unix)]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use super::secrets::{SecretBackend, SecretResult};

const ERROR: &str = "local secret storage is unavailable";
#[cfg_attr(not(unix), allow(dead_code))]
const MAX_SECRET_BYTES: usize = 16 * 1024;

pub fn directory() -> Option<PathBuf> {
    super::loader::runtime_env_os("EINFACHLLM_SECRET_DIR")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

/// No I/O mutation: the setup page only advertises an existing safe store.
pub fn available() -> bool {
    directory().is_some_and(|dir| available_in(&dir))
}

#[cfg(not(unix))]
fn available_in(_path: &Path) -> bool {
    false
}

#[cfg(unix)]
fn available_in(path: &Path) -> bool {
    let Ok(directory) = open_directory(path) else {
        return false;
    };
    // SAFETY: the checked directory descriptor and static C string are valid.
    // Effective credentials match openat; W_OK also detects read-only mounts.
    unsafe {
        libc::faccessat(
            directory.as_raw_fd(),
            c".".as_ptr(),
            libc::W_OK | libc::X_OK,
            libc::AT_EACCESS,
        ) == 0
    }
}

#[cfg(unix)]
fn open_directory(path: &Path) -> Result<File, String> {
    // O_NOFOLLOW applies only to the final component. A trailing slash or
    // `/.` otherwise turns a root symlink into an intermediate component.
    let path: PathBuf = path.components().collect();
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|_| ERROR.to_owned())?;
    check_owner(&file, true)?;
    Ok(file)
}

#[cfg(unix)]
fn check_owner(file: &File, directory: bool) -> Result<(), String> {
    let meta = file.metadata().map_err(|_| ERROR.to_owned())?;
    // SAFETY: geteuid takes no arguments and only reads process identity.
    let owner = unsafe { libc::geteuid() };
    if meta.uid() != owner
        || meta.mode() & 0o077 != 0
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file() || meta.nlink() != 1
        }
    {
        return Err(ERROR.to_owned());
    }
    Ok(())
}

#[cfg_attr(not(unix), allow(dead_code))]
fn identifier(id: &str) -> Result<CString, String> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(ERROR.to_owned());
    }
    CString::new(id).map_err(|_| ERROR.to_owned())
}

#[cfg(unix)]
fn open_secret(dir: &File, id: &str, create: bool) -> Result<File, String> {
    let id = identifier(id)?;
    let access = if create {
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL
    } else {
        libc::O_RDONLY
    };
    // SAFETY: directory fd and NUL-terminated identifier stay live through
    // openat. O_NOFOLLOW rejects links; O_EXCL never overwrites a secret.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            id.as_ptr(),
            access | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            0o600,
        )
    };
    if fd < 0 {
        return Err(ERROR.to_owned());
    }
    // SAFETY: openat returned a new owned descriptor above.
    let file = unsafe { File::from_raw_fd(fd) };
    check_owner(&file, false)?;
    Ok(file)
}

/// A new secret is rolled back on drop until the corresponding YAML save
/// succeeds. Neither Debug nor a plaintext accessor is intentionally exposed.
#[cfg_attr(not(unix), allow(dead_code))]
pub struct CreatedSecret {
    directory: File,
    id: String,
    persisted: bool,
}

impl CreatedSecret {
    pub fn reference(&self) -> String {
        format!("${{local:{}}}", self.id)
    }
    pub fn persist(mut self) {
        self.persisted = true;
    }
}

#[cfg(unix)]
impl Drop for CreatedSecret {
    fn drop(&mut self) {
        if !self.persisted {
            if let Ok(id) = identifier(&self.id) {
                // SAFETY: the original directory fd and identifier remain
                // valid; unlinkat removes only the newly created identifier.
                unsafe {
                    libc::unlinkat(self.directory.as_raw_fd(), id.as_ptr(), 0);
                }
            }
        }
    }
}

/// The directory comes from trusted deployment configuration, never a request.
#[cfg(not(unix))]
pub fn store_in(_path: &Path, _secret: &str) -> Result<CreatedSecret, String> {
    Err(ERROR.to_owned())
}

/// The directory comes from trusted deployment configuration, never a request.
#[cfg(unix)]
pub fn store_in(path: &Path, secret: &str) -> Result<CreatedSecret, String> {
    if secret.is_empty() || secret.len() > MAX_SECRET_BYTES || secret.contains(['\r', '\n', '\0']) {
        return Err(
            "provider key must be nonempty, single-line and at most 16384 bytes".to_owned(),
        );
    }
    if !path.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|_| ERROR.to_owned())?;
    }
    let directory = open_directory(path)?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let mut file = open_secret(&directory, &id, true)?;
    let created = CreatedSecret {
        directory,
        id,
        persisted: false,
    };
    file.write_all(secret.as_bytes())
        .and_then(|_| file.sync_all())
        .map_err(|_| ERROR.to_owned())?;
    Ok(created)
}

#[cfg(not(unix))]
fn read_from(_path: &Path, _id: &str) -> SecretResult {
    Err(ERROR.to_owned())
}

#[cfg(unix)]
fn read_from(path: &Path, id: &str) -> SecretResult {
    let dir = open_directory(path)?;
    let mut secret = String::new();
    open_secret(&dir, id, false)?
        .take((MAX_SECRET_BYTES + 1) as u64)
        .read_to_string(&mut secret)
        .map_err(|_| ERROR.to_owned())?;
    if secret.is_empty() || secret.len() > MAX_SECRET_BYTES {
        return Err(ERROR.to_owned());
    }
    Ok(secret)
}

pub struct LocalBackend;

impl SecretBackend for LocalBackend {
    fn scheme(&self) -> &'static str {
        "local"
    }
    fn get(&self, locator: &str, field: Option<&str>) -> SecretResult {
        if field.is_some() {
            return Err(ERROR.to_owned());
        }
        read_from(&directory().ok_or_else(|| ERROR.to_owned())?, locator)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    fn path() -> PathBuf {
        std::env::temp_dir().join(format!("einfachllm-secrets-test-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn local_secret_roundtrip_permissions_and_rollback() {
        let dir = path();
        let created = store_in(&dir, "provider-secret").unwrap();
        let id = created.id.clone();
        assert_eq!(read_from(&dir, &id).unwrap(), "provider-secret");
        assert_eq!(std::fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            std::fs::metadata(dir.join(&id)).unwrap().mode() & 0o777,
            0o600
        );
        drop(created);
        assert!(!dir.join(&id).exists());
        let created = store_in(&dir, "retained").unwrap();
        let id = created.id.clone();
        created.persist();
        assert_eq!(read_from(&dir, &id).unwrap(), "retained");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_secret_availability_requires_a_safe_writable_directory() {
        let dir = path();
        assert!(!available_in(&dir));
        let created = store_in(&dir, "secret").unwrap();
        assert!(available_in(&dir));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        // Root may write despite ordinary permission bits; do not assert a
        // false failure for a privileged test process.
        // SAFETY: geteuid only reads the process identity.
        if unsafe { libc::geteuid() } != 0 {
            assert!(!available_in(&dir));
        }
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(!available_in(&dir));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        drop(created);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_secret_rejects_paths_links_unsafe_modes_and_oversize() {
        let dir = path();
        let created = store_in(&dir, "secret").unwrap();
        for id in [
            "../secret",
            "/etc/passwd",
            "",
            "ABCDEF0123456789ABCDEF0123456789",
        ] {
            assert!(read_from(&dir, id).is_err());
        }
        let alias = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        symlink(dir.join(&created.id), dir.join(alias)).unwrap();
        assert!(read_from(&dir, alias).is_err());
        let hardlink = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        std::fs::hard_link(dir.join(&created.id), dir.join(hardlink)).unwrap();
        assert!(read_from(&dir, hardlink).is_err());
        std::fs::remove_file(dir.join(hardlink)).unwrap();
        let linked_dir = path();
        symlink(&dir, &linked_dir).unwrap();
        for alias in [
            linked_dir.clone(),
            PathBuf::from(format!("{}/", linked_dir.display())),
            linked_dir.join("."),
        ] {
            assert!(store_in(&alias, "secret").is_err());
            assert!(!available_in(&alias));
            assert!(read_from(&alias, &created.id).is_err());
        }
        std::fs::remove_file(linked_dir).unwrap();
        std::fs::set_permissions(
            dir.join(&created.id),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(read_from(&dir, &created.id).is_err());
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(store_in(&dir, "secret").is_err());
        for secret in [
            "".to_owned(),
            "line\nbreak".to_owned(),
            "x".repeat(MAX_SECRET_BYTES + 1),
        ] {
            assert!(store_in(&dir, &secret).is_err());
        }
        drop(created);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn local_secret_rollback_keeps_original_directory_handle() {
        let dir = path();
        let created = store_in(&dir, "secret").unwrap();
        let id = created.id.clone();
        let moved = path();
        let replacement = path();
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::create_dir(&replacement).unwrap();
        std::fs::write(replacement.join(&id), "do not remove").unwrap();
        symlink(&replacement, &dir).unwrap();
        drop(created);
        assert!(!moved.join(&id).exists());
        assert_eq!(
            std::fs::read_to_string(replacement.join(id)).unwrap(),
            "do not remove"
        );
        assert!(LocalBackend.get("anything", Some("field")).is_err());
        std::fs::remove_file(dir).unwrap();
        std::fs::remove_dir_all(moved).unwrap();
        std::fs::remove_dir_all(replacement).unwrap();
    }
}
