//! 原子文件替换：使用目录 fd（openat + O_NOFOLLOW）约束路径解析，并用
//! renameat2(RENAME_NOREPLACE / RENAME_EXCHANGE) 消除“先删除再重命名”窗口。
//!
//! 语义：
//! - 目标原本不存在：RENAME_NOREPLACE；执行期间外部创建目标则 EEXIST 拒绝。
//! - 目标原本存在：RENAME_EXCHANGE 原子交换；校验换出的旧对象身份与预期一致，
//!   不一致则原子换回并拒绝；随后 unlinking 旧对象（保留在 staging 路径的副本）。
//! - 任意父目录组件被替换为符号链接：openat(O_NOFOLLOW) 失败并拒绝。

use crate::xpkg::{Result, XpkgError};

fn atomic_err(message: impl Into<String>) -> XpkgError {
    XpkgError::new_categorized("E_FILESYSTEM_FAILED", "filesystem", message).fail_closed()
}
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
#[cfg(test)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

pub type FileIdentity = (u64, u64);

#[cfg(test)]
pub fn identity_of(path: &Path) -> Result<Option<FileIdentity>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(atomic_err(format!(
            "无法观察目标 {}: {}",
            path.display(),
            error
        ))),
    }
}

pub(crate) fn retry_eintr<F: FnMut() -> i32>(mut operation: F) -> i32 {
    loop {
        let rc = operation();
        if rc < 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {
            continue;
        }
        return rc;
    }
}

fn fstat_identity(fd: RawFd) -> Result<FileIdentity> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| unsafe { libc::fstat(fd, &mut stat) });
    if rc != 0 {
        return Err(atomic_err(format!(
            "无法读取目录对象身份: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok((stat.st_dev as u64, stat.st_ino as u64))
}

fn cstring(value: &std::ffi::OsStr, what: &str) -> Result<CString> {
    CString::new(value.as_bytes())
        .map_err(|_| atomic_err(format!("{} 包含 NUL", what)))
}

fn single_name(path: &Path, what: &str) -> Result<(PathBuf, CString)> {
    let mut components = path.components();
    let name = match (components.next(), components.next()) {
        (Some(Component::Normal(name)), None) => name,
        _ => {
            return Err(atomic_err(format!(
                "{} 不是单一路径组件: {}",
                what,
                path.display()
            )))
        }
    };
    let c = cstring(name, what)?;
    Ok((PathBuf::from(name), c))
}

struct RootDir {
    fd: OwnedFd,
}

impl RootDir {
    fn open(root: &Path) -> Result<Self> {
        let normalized = crate::pathguard::normalize_absolute(root)?;
        let c = cstring(normalized.as_os_str(), "install_root")?;
        // SAFETY: c is a valid NUL-terminated path.
        let fd = retry_eintr(|| unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        });
        if fd < 0 {
            let error = std::io::Error::last_os_error();
            return Err(atomic_err(format!(
                "无法打开安装根目录 {}（拒绝符号链接）: {}",
                normalized.display(),
                error
            )));
        }
        // SAFETY: fd is a fresh owned descriptor.
        Ok(Self {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        })
    }

    fn open_parent(&self, relative_parent: &Path, create: bool) -> Result<OwnedFd> {
        let mut current: OwnedFd = self
            .fd
            .try_clone()
            .map_err(|error| atomic_err(format!("无法复制根目录 fd: {}", error)))?;
        for component in relative_parent.components() {
            match component {
                Component::CurDir => continue,
                Component::Normal(name) => {
                    let c = cstring(name, "路径组件")?;
                    let mut next = retry_eintr(|| unsafe {
                        libc::openat(
                            current.as_raw_fd(),
                            c.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    });
                    if next < 0 {
                        let error = std::io::Error::last_os_error();
                        if create && error.kind() == std::io::ErrorKind::NotFound {
                            let created = retry_eintr(|| unsafe {
                                libc::mkdirat(current.as_raw_fd(), c.as_ptr(), 0o755)
                            });
                            let mut newly_created = false;
                            if created != 0 {
                                let mk_error = std::io::Error::last_os_error();
                                if mk_error.kind() != std::io::ErrorKind::AlreadyExists {
                                    return Err(atomic_err(format!(
                                        "无法创建目录组件 {}: {}",
                                        name.to_string_lossy(),
                                        mk_error
                                    )));
                                }
                            } else {
                                newly_created = true;
                            }
                            if newly_created {
                                let synced = retry_eintr(|| unsafe { libc::fsync(current.as_raw_fd()) });
                                if synced != 0 {
                                    return Err(atomic_err(format!(
                                        "新目录父目录 fsync 失败 {}: {}",
                                        name.to_string_lossy(),
                                        std::io::Error::last_os_error()
                                    )));
                                }
                            }
                            next = retry_eintr(|| unsafe {
                                libc::openat(
                                    current.as_raw_fd(),
                                    c.as_ptr(),
                                    libc::O_RDONLY
                                        | libc::O_DIRECTORY
                                        | libc::O_NOFOLLOW
                                        | libc::O_CLOEXEC,
                                )
                            });
                        }
                        if next < 0 {
                            let error = std::io::Error::last_os_error();
                            return Err(atomic_err(format!(
                                "路径组件不可安全解析（不存在或为符号链接）{}: {}",
                                name.to_string_lossy(),
                                error
                            )));
                        }
                    }
                    // SAFETY: next is a fresh owned descriptor.
                    current = unsafe { OwnedFd::from_raw_fd(next) };
                }
                _ => {
                    return Err(atomic_err(format!(
                        "父路径包含非法组件: {}",
                        relative_parent.display()
                    )))
                }
            }
        }
        Ok(current)
    }

    fn open_parent_optional(&self, relative_parent: &Path) -> Result<Option<OwnedFd>> {
        let mut current: OwnedFd = self
            .fd
            .try_clone()
            .map_err(|error| atomic_err(format!("无法复制根目录 fd: {}", error)))?;
        for component in relative_parent.components() {
            match component {
                Component::CurDir => continue,
                Component::Normal(name) => {
                    let c = cstring(name, "路径组件")?;
                    let next = retry_eintr(|| unsafe {
                        libc::openat(
                            current.as_raw_fd(),
                            c.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                        )
                    });
                    if next < 0 {
                        let error = std::io::Error::last_os_error();
                        if error.kind() == std::io::ErrorKind::NotFound {
                            return Ok(None);
                        }
                        return Err(atomic_err(format!(
                            "路径组件不可安全解析（不存在或为符号链接）{}: {}",
                            name.to_string_lossy(),
                            error
                        )));
                    }
                    current = unsafe { OwnedFd::from_raw_fd(next) };
                }
                _ => {
                    return Err(atomic_err(format!(
                        "父路径包含非法组件: {}",
                        relative_parent.display()
                    )))
                }
            }
        }
        Ok(Some(current))
    }
}

#[cfg(test)]
thread_local! {
    static TEST_FAIL_DIR_SYNC: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn set_test_fail_dir_sync(substring: Option<&str>) {
    TEST_FAIL_DIR_SYNC.with(|flag| *flag.borrow_mut() = substring.map(str::to_string));
}

struct PendingDirectory {
    identity: FileIdentity,
    directory: OwnedFd,
}

pub struct DirectorySync {
    directories: BTreeMap<PathBuf, PendingDirectory>,
}

impl DirectorySync {
    pub fn new() -> Self {
        Self {
            directories: BTreeMap::new(),
        }
    }

    /// 按目录对象身份 `(st_dev, st_ino)` 去重，并记录路径标签：
    /// - 同一目录对象（同一路径重复或不同路径别名）只同步一次；
    /// - 同一路径被外部替换为另一目录对象时，不复用旧 fd，替换为新对象；
    /// - fsync 失败时保留未成功条目供重试，不丢弃待同步任务。
    pub fn defer(&mut self, parent: PathBuf, directory: &OwnedFd) -> Result<()> {
        let identity = fstat_identity(directory.as_raw_fd())?;
        if let Some(existing) = self.directories.get(&parent) {
            if existing.identity == identity {
                return Ok(());
            }
            // 同一路径现在指向不同目录对象：旧路径条目不再代表该对象。
            self.directories.remove(&parent);
        }
        if self
            .directories
            .values()
            .any(|existing| existing.identity == identity)
        {
            return Ok(());
        }
        let directory = directory
            .try_clone()
            .map_err(|error| atomic_err(format!("无法复制待同步目录 fd: {}", error)))?;
        self.directories
            .insert(parent, PendingDirectory { identity, directory });
        Ok(())
    }

    #[cfg(test)]
    pub fn pending_len(&self) -> usize {
        self.directories.len()
    }

    pub fn sync_all(&mut self) -> Result<()> {
        loop {
            let Some((path, entry)) = self.directories.iter().next() else {
                return Ok(());
            };
            let path = path.clone();
            let fd = entry.directory.as_raw_fd();
            #[cfg(test)]
            if TEST_FAIL_DIR_SYNC.with(|flag| {
                flag.borrow()
                    .as_deref()
                    .is_some_and(|substring| path.to_string_lossy().contains(substring))
            }) {
                return Err(atomic_err(format!(
                    "目录 fsync 失败 {}: injected EIO",
                    path.display()
                )));
            }
            let result = retry_eintr(|| unsafe { libc::fsync(fd) });
            if result != 0 {
                return Err(atomic_err(format!(
                    "目录 fsync 失败 {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                )));
            }
            self.directories.remove(&path);
        }
    }
}

impl Drop for DirectorySync {
    fn drop(&mut self) {
        if self.directories.is_empty() {
            return;
        }
        crate::info!(
            "  警告: 待同步目录批次在销毁时仍有 {} 项未确认，执行尽力同步",
            self.directories.len()
        );
        let _ = self.sync_all();
    }
}

pub fn fsync_dir(path: &Path) -> Result<()> {
    let c = cstring(path.as_os_str(), "目录路径")?;
    // 允许可信根的祖先符号链接（负责人决策 5 A）；根/产品路径边界由
    // PathGuard 与 RootDir 的逐组件 O_NOFOLLOW 负责。
    let fd = retry_eintr(|| unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    });
    if fd < 0 {
        return Err(atomic_err(format!(
            "无法打开目录进行同步 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    file.sync_all()
        .map_err(|error| atomic_err(format!("目录 fsync 失败 {}: {}", path.display(), error)))
}

pub fn fsync_parent(path: &Path) -> Result<()> {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => fsync_dir(parent),
        _ => Ok(()),
    }
}

pub fn fsync_file(path: &Path) -> Result<()> {
    let c = cstring(path.as_os_str(), "文件路径")?;
    let mut fd = retry_eintr(|| unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    });
    if fd < 0 {
        fd = retry_eintr(|| unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        });
    }
    if fd < 0 {
        return Err(atomic_err(format!(
            "无法打开文件进行同步 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    file.sync_all()
        .map_err(|error| atomic_err(format!("文件 fsync 失败 {}: {}", path.display(), error)))
}

pub fn create_dir_all_synced(path: &Path) -> Result<()> {
    if path.as_os_str().is_empty() {
        return Ok(());
    }
    let mut missing = Vec::new();
    let mut current = path.to_path_buf();
    while !current.exists() {
        missing.push(current.clone());
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => current = parent.to_path_buf(),
            _ => break,
        }
    }
    std::fs::create_dir_all(path).map_err(|error| atomic_err(error.to_string()))?;
    for directory in missing.iter().rev() {
        if let Some(parent) = directory.parent() {
            if !parent.as_os_str().is_empty() {
                fsync_dir(parent)?;
            }
        }
        fsync_dir(directory)?;
    }
    Ok(())
}

pub fn write_file_synced(path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            create_dir_all_synced(parent)?;
        }
    }
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| atomic_err(format!("无法写入 {}: {}", path.display(), error)))?;
    file.write_all(data)
        .map_err(|error| atomic_err(error.to_string()))?;
    file.sync_all()
        .map_err(|error| atomic_err(format!("文件 fsync 失败 {}: {}", path.display(), error)))?;
    drop(file);
    fsync_parent(path)
}

pub fn sync_filesystem(path: &Path) -> Result<()> {
    let c = cstring(path.as_os_str(), "文件系统路径")?;
    let fd = retry_eintr(|| unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    });
    if fd < 0 {
        return Err(atomic_err(format!(
            "无法打开文件系统路径进行同步 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let rc = retry_eintr(|| unsafe { libc::syncfs(fd) });
    let error = if rc != 0 {
        Some(std::io::Error::last_os_error())
    } else {
        None
    };
    unsafe {
        libc::close(fd);
    }
    if let Some(error) = error {
        return Err(atomic_err(format!(
            "文件系统同步失败 {}: {}",
            path.display(),
            error
        )));
    }
    Ok(())
}

fn absolute_for_io(path: &Path) -> Result<PathBuf> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| atomic_err(format!("无法确定当前目录: {}", error)))?
            .join(path)
    };
    crate::pathguard::normalize_absolute(&absolute)
}

fn open_io_parent(path: &Path, create: bool) -> Result<(OwnedFd, CString)> {
    let absolute = absolute_for_io(path)?;
    // 允许 install_root 之上的可信符号链接祖先（与既有 PathGuard 语义一致）；
    // 解析后的父路径再由 RootDir/open_parent 逐组件 O_NOFOLLOW 打开，
    // 解析后父目录被替换为符号链接时拒绝外写。
    let (root, resolved) = crate::pathguard::resolve_trusted_io_path(&absolute)?;
    let root_dir = RootDir::open(&root)?;
    let (parent, name_path) = split_under_root(&root, &resolved)?;
    let directory = root_dir.open_parent(&parent, create)?;
    let name = single_name(&name_path, "文件名")?.1;
    Ok((directory, name))
}

fn resolve_under_root(root: &Path, path: &Path) -> Result<(PathBuf, PathBuf)> {
    let normalized_root = crate::pathguard::normalize_absolute(root)?;
    let normalized_path = absolute_for_io(path)?;
    let relative = normalized_path.strip_prefix(&normalized_root).map_err(|_| {
        atomic_err(format!(
            "路径不在安装根内: {} (root {})",
            normalized_path.display(),
            normalized_root.display()
        ))
    })?;
    let canonical_root = crate::pathguard::canonicalize_root_ancestors(&normalized_root)?;
    Ok((canonical_root.clone(), canonical_root.join(relative)))
}

fn open_io_parent_in(root: &Path, path: &Path, create: bool) -> Result<(OwnedFd, CString)> {
    let (canonical_root, resolved) = resolve_under_root(root, path)?;
    let root_dir = RootDir::open(&canonical_root)?;
    let (parent, name_path) = split_under_root(&canonical_root, &resolved)?;
    let directory = root_dir.open_parent(&parent, create)?;
    let name = single_name(&name_path, "文件名")?.1;
    Ok((directory, name))
}

/// O4-03：复制使用解析后的父目录 fd + openat/no-follow + 临时文件原子替换，
/// 父目录在解析后被替换为符号链接时拒绝外写。
pub fn copy_file_synced(source: &Path, target: &Path) -> Result<u64> {
    let (source_dir, source_name) = open_io_parent(source, false)?;
    let (target_dir, target_name) = open_io_parent(target, true)?;
    copy_file_with_parents(source, target, source_dir, source_name, target_dir, target_name)
}

/// 显式 install_root 边界复制：可信根祖先解析后，根内父目录逐组件 `O_NOFOLLOW`。
pub fn copy_file_synced_in(root: &Path, source: &Path, target: &Path) -> Result<u64> {
    let (target_dir, target_name) = open_io_parent_in(root, target, true)?;
    let (source_dir, source_name) = {
        let normalized_root = crate::pathguard::normalize_absolute(root)?;
        let normalized_source = absolute_for_io(source)?;
        if normalized_source.starts_with(&normalized_root) {
            open_io_parent_in(root, source, false)?
        } else {
            open_io_parent(source, false)?
        }
    };
    copy_file_with_parents(source, target, source_dir, source_name, target_dir, target_name)
}

fn copy_file_with_parents(
    source: &Path,
    target: &Path,
    source_dir: OwnedFd,
    source_name: CString,
    target_dir: OwnedFd,
    target_name: CString,
) -> Result<u64> {
    use std::os::unix::fs::PermissionsExt;
    let source_fd = retry_eintr(|| unsafe {
        libc::openat(
            source_dir.as_raw_fd(),
            source_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    });
    if source_fd < 0 {
        return Err(atomic_err(format!(
            "无法打开复制源 {}: {}",
            source.display(),
            std::io::Error::last_os_error()
        )));
    }
    let mut input = unsafe { File::from_raw_fd(source_fd) };
    let source_metadata = input
        .metadata()
        .map_err(|error| atomic_err(format!("无法检查复制源 {}: {}", source.display(), error)))?;
    if !source_metadata.is_file() {
        return Err(atomic_err(format!("复制源不是普通文件: {}", source.display())));
    }
    let mode = source_metadata.permissions().mode() & 0o7777;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COPY_COUNTER: AtomicU64 = AtomicU64::new(0);
    let sequence = COPY_COUNTER.fetch_add(1, Ordering::Relaxed);
    let temp_name_text = format!(
        ".{}.xpn-copy-{}-{}",
        target_name.to_string_lossy(),
        std::process::id(),
        sequence
    );
    let temp_name = CString::new(temp_name_text).map_err(|_| atomic_err("复制临时文件名包含 NUL".to_string()))?;
    let temp_fd = retry_eintr(|| unsafe {
        libc::openat(
            target_dir.as_raw_fd(),
            temp_name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600 as libc::c_uint,
        )
    });
    if temp_fd < 0 {
        return Err(atomic_err(format!(
            "无法创建复制临时文件 {}: {}",
            target.display(),
            std::io::Error::last_os_error()
        )));
    }
    let mut output = unsafe { File::from_raw_fd(temp_fd) };
    let outcome = (|| -> Result<u64> {
        let copied = std::io::copy(&mut input, &mut output)
            .map_err(|error| atomic_err(format!("复制 {} 失败: {}", target.display(), error)))?;
        let rc = retry_eintr(|| unsafe { libc::fchmod(output.as_raw_fd(), mode as libc::mode_t) });
        if rc != 0 {
            return Err(atomic_err(format!(
                "无法设置复制目标权限 {}: {}",
                target.display(),
                std::io::Error::last_os_error()
            )));
        }
        output.sync_all().map_err(|error| {
            atomic_err(format!("文件 fsync 失败 {}: {}", target.display(), error))
        })?;
        drop(output);
        let renamed = retry_eintr(|| unsafe {
            libc::renameat(
                target_dir.as_raw_fd(),
                temp_name.as_ptr(),
                target_dir.as_raw_fd(),
                target_name.as_ptr(),
            )
        });
        if renamed != 0 {
            return Err(atomic_err(format!(
                "无法原子替换复制目标 {}: {}",
                target.display(),
                std::io::Error::last_os_error()
            )));
        }
        let synced = retry_eintr(|| unsafe { libc::fsync(target_dir.as_raw_fd()) });
        if synced != 0 {
            return Err(atomic_err(format!(
                "复制目标父目录 fsync 失败 {}: {}",
                target.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(copied)
    })();
    if outcome.is_err() {
        let _ = retry_eintr(|| unsafe {
            libc::unlinkat(target_dir.as_raw_fd(), temp_name.as_ptr(), 0)
        });
    }
    outcome
}

pub fn remove_file_synced(path: &Path) -> Result<()> {
    if path.is_absolute() {
        let absolute = absolute_for_io(path)?;
        let (root, resolved) = crate::pathguard::resolve_trusted_io_path(&absolute)?;
        let root_dir = RootDir::open(&root)?;
        let (parent, name_path) = split_under_root(&root, &resolved)?;
        let name = single_name(&name_path, "文件名")?.1;
        let directory = match root_dir.open_parent(&parent, false) {
            Ok(directory) => directory,
            Err(error) => {
                return if std::fs::symlink_metadata(&absolute).is_err() {
                    Ok(())
                } else {
                    Err(error)
                };
            }
        };
        let rc = retry_eintr(|| unsafe {
            libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0)
        });
        if rc == 0 {
            let synced = retry_eintr(|| unsafe { libc::fsync(directory.as_raw_fd()) });
            if synced != 0 {
                return Err(atomic_err(format!(
                    "删除后父目录 fsync 失败 {}: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                )));
            }
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(atomic_err(format!("无法删除 {}: {}", path.display(), error)));
    }
    match std::fs::remove_file(path) {
        Ok(()) => fsync_parent(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(atomic_err(error.to_string())),
    }
}

/// 显式 install_root 边界存在性检查（父目录符号链接直接拒绝）。
pub fn path_exists_in_root(root: &Path, path: &Path) -> Result<bool> {
    let (canonical_root, resolved) = resolve_under_root(root, path)?;
    let root_dir = RootDir::open(&canonical_root)?;
    let (parent, name_path) = split_under_root(&canonical_root, &resolved)?;
    let name = single_name(&name_path, "文件名")?.1;
    let Some(directory) = root_dir.open_parent_optional(&parent)? else {
        return Ok(false);
    };
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| unsafe {
        libc::fstatat(
            directory.as_raw_fd(),
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    });
    if rc == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::NotFound {
        return Ok(false);
    }
    Err(atomic_err(format!(
        "无法检查路径存在性 {}: {}",
        path.display(),
        error
    )))
}

/// 显式 install_root 边界删除：根内父目录逐组件 `O_NOFOLLOW`。
pub fn remove_file_synced_in(root: &Path, path: &Path) -> Result<()> {
    let (canonical_root, resolved) = resolve_under_root(root, path)?;
    let root_dir = RootDir::open(&canonical_root)?;
    let (parent, name_path) = split_under_root(&canonical_root, &resolved)?;
    let name = single_name(&name_path, "文件名")?.1;
    let directory = match root_dir.open_parent(&parent, false) {
        Ok(directory) => directory,
        Err(error) => {
            return if std::fs::symlink_metadata(absolute_for_io(path)?).is_err() {
                Ok(())
            } else {
                Err(error)
            };
        }
    };
    let rc = retry_eintr(|| unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) });
    if rc == 0 {
        let synced = retry_eintr(|| unsafe { libc::fsync(directory.as_raw_fd()) });
        if synced != 0 {
            return Err(atomic_err(format!(
                "删除后父目录 fsync 失败 {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::NotFound {
        return Ok(());
    }
    Err(atomic_err(format!("无法删除 {}: {}", path.display(), error)))
}

/// 显式 install_root 边界的空目录清理（缺失/非空视为无需清理）。
pub fn remove_dir_if_empty_synced_in(root: &Path, path: &Path) -> Result<()> {
    let (canonical_root, resolved) = resolve_under_root(root, path)?;
    let root_dir = RootDir::open(&canonical_root)?;
    let (parent, name_path) = split_under_root(&canonical_root, &resolved)?;
    let name = single_name(&name_path, "目录名")?.1;
    let directory = match root_dir.open_parent(&parent, false) {
        Ok(directory) => directory,
        Err(_) => return Ok(()),
    };
    let rc = retry_eintr(|| unsafe {
        libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), libc::AT_REMOVEDIR)
    });
    if rc == 0 {
        let synced = retry_eintr(|| unsafe { libc::fsync(directory.as_raw_fd()) });
        if synced != 0 {
            return Err(atomic_err(format!(
                "目录删除后父目录 fsync 失败 {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            )));
        }
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
    ) {
        return Ok(());
    }
    Err(atomic_err(format!("无法删除目录 {}: {}", path.display(), error)))
}

/// 显式 install_root 边界目录创建：逐组件 `mkdirat/openat(O_NOFOLLOW)`。
pub fn create_dir_all_synced_in(root: &Path, path: &Path) -> Result<()> {
    let (canonical_root, resolved) = resolve_under_root(root, path)?;
    let root_dir = RootDir::open(&canonical_root)?;
    let relative = resolved.strip_prefix(&canonical_root).map_err(|_| {
        atomic_err(format!("路径不在安装根内: {}", path.display()))
    })?;
    if relative.as_os_str().is_empty() {
        return Ok(());
    }
    let directory = root_dir.open_parent(relative, true)?;
    let synced = retry_eintr(|| unsafe { libc::fsync(directory.as_raw_fd()) });
    if synced != 0 {
        return Err(atomic_err(format!(
            "目录 fsync 失败 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let root_synced = retry_eintr(|| unsafe { libc::fsync(root_dir.fd.as_raw_fd()) });
    if root_synced != 0 {
        return Err(atomic_err(format!(
            "安装根 fsync 失败 {}: {}",
            canonical_root.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// 显式 install_root 边界写入（O_NOFOLLOW；父目录替换为符号链接时拒绝外写）。
pub fn write_file_synced_in(root: &Path, path: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let (directory, name) = open_io_parent_in(root, path, true)?;
    let fd = retry_eintr(|| unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o666 as libc::c_uint,
        )
    });
    if fd < 0 {
        return Err(atomic_err(format!(
            "无法写入 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(data).map_err(|error| atomic_err(error.to_string()))?;
    file.sync_all()
        .map_err(|error| atomic_err(format!("文件 fsync 失败 {}: {}", path.display(), error)))?;
    drop(file);
    let synced = retry_eintr(|| unsafe { libc::fsync(directory.as_raw_fd()) });
    if synced != 0 {
        return Err(atomic_err(format!(
            "父目录 fsync 失败 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// 显式 install_root 边界 rename（同父目录 fd 内 `renameat` 原子替换）。
pub fn rename_in_root(root: &Path, from: &Path, to: &Path) -> Result<()> {
    let (canonical_root, resolved_from) = resolve_under_root(root, from)?;
    let (_, resolved_to) = resolve_under_root(root, to)?;
    if resolved_from.parent() != resolved_to.parent() {
        return Err(atomic_err(format!(
            "拒绝跨目录 rename: {} -> {}",
            from.display(),
            to.display()
        )));
    }
    let root_dir = RootDir::open(&canonical_root)?;
    let (parent, from_name_path) = split_under_root(&canonical_root, &resolved_from)?;
    let (_, to_name_path) = split_under_root(&canonical_root, &resolved_to)?;
    let from_name = single_name(&from_name_path, "源文件名")?.1;
    let to_name = single_name(&to_name_path, "目标文件名")?.1;
    let directory = root_dir.open_parent(&parent, false)?;
    let rc = retry_eintr(|| unsafe {
        libc::renameat(
            directory.as_raw_fd(),
            from_name.as_ptr(),
            directory.as_raw_fd(),
            to_name.as_ptr(),
        )
    });
    if rc != 0 {
        return Err(atomic_err(format!(
            "无法写入 {}: {}",
            to.display(),
            std::io::Error::last_os_error()
        )));
    }
    let synced = retry_eintr(|| unsafe { libc::fsync(directory.as_raw_fd()) });
    if synced != 0 {
        return Err(atomic_err(format!(
            "rename 后父目录 fsync 失败 {}: {}",
            to.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// 显式 install_root 边界符号链接创建（父目录 fd + `symlinkat`，不跟随父目录符号链接）。
pub fn symlink_synced_in(root: &Path, path: &Path, target: &str) -> Result<()> {
    let (directory, name) = open_io_parent_in(root, path, true)?;
    let target_c = CString::new(target).map_err(|_| atomic_err("符号链接目标包含 NUL".to_string()))?;
    let rc = retry_eintr(|| unsafe {
        libc::symlinkat(target_c.as_ptr(), directory.as_raw_fd(), name.as_ptr())
    });
    if rc != 0 {
        return Err(atomic_err(format!(
            "无法创建链接 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    let synced = retry_eintr(|| unsafe { libc::fsync(directory.as_raw_fd()) });
    if synced != 0 {
        return Err(atomic_err(format!(
            "链接父目录 fsync 失败 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn remove_tree_at(parent_fd: RawFd, name: &CString, original: &Path) -> Result<()> {
    let fd = retry_eintr(|| unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    });
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(atomic_err(format!(
            "无法安全打开待删除目录 {}: {}",
            original.display(),
            error
        )));
    }
    let directory = unsafe { libc::fdopendir(fd) };
    if directory.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(atomic_err(format!(
            "无法读取待删除目录 {}: {}",
            original.display(),
            error
        )));
    }
    let mut names: Vec<CString> = Vec::new();
    loop {
        unsafe { *libc::__errno_location() = 0 };
        let entry = unsafe { libc::readdir(directory) };
        if entry.is_null() {
            let errno = unsafe { *libc::__errno_location() };
            if errno != 0 {
                let error = std::io::Error::from_raw_os_error(errno);
                unsafe { libc::closedir(directory) };
                return Err(atomic_err(format!(
                    "读取目录项失败 {}: {}",
                    original.display(),
                    error
                )));
            }
            break;
        }
        let bytes = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        let child = CString::new(bytes).map_err(|_| atomic_err("目录项名称包含 NUL".to_string()))?;
        names.push(child);
    }
    unsafe { libc::closedir(directory) };
    let dir_fd = retry_eintr(|| unsafe {
        libc::openat(
            parent_fd,
            name.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    });
    if dir_fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(atomic_err(format!(
            "无法重新打开待删除目录 {}: {}",
            original.display(),
            error
        )));
    }
    for child in names {
        let sub = retry_eintr(|| unsafe {
            libc::openat(
                dir_fd,
                child.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        });
        if sub >= 0 {
            unsafe { libc::close(sub) };
            if let Err(error) = remove_tree_at(dir_fd, &child, original) {
                unsafe { libc::close(dir_fd) };
                return Err(error);
            }
        } else {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::NotFound {
                continue;
            }
            let rc = retry_eintr(|| unsafe { libc::unlinkat(dir_fd, child.as_ptr(), 0) });
            if rc != 0 {
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::NotFound {
                    unsafe { libc::close(dir_fd) };
                    return Err(atomic_err(format!(
                        "无法删除目录项 {}: {}",
                        original.display(),
                        error
                    )));
                }
            }
        }
    }
    unsafe { libc::close(dir_fd) };
    let rc = retry_eintr(|| unsafe {
        libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR)
    });
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::NotFound {
            return Ok(());
        }
        return Err(atomic_err(format!(
            "无法删除目录 {}: {}",
            original.display(),
            error
        )));
    }
    Ok(())
}

/// 显式 install_root 边界递归目录删除：父目录 fd + O_NOFOLLOW 逐层删除。
pub fn remove_dir_all_synced_in(root: &Path, path: &Path) -> Result<()> {
    let (canonical_root, resolved) = resolve_under_root(root, path)?;
    let root_dir = RootDir::open(&canonical_root)?;
    let (parent, name_path) = split_under_root(&canonical_root, &resolved)?;
    let name = single_name(&name_path, "目录名")?.1;
    let directory = root_dir.open_parent(&parent, false)?;
    remove_tree_at(directory.as_raw_fd(), &name, path)?;
    let synced = retry_eintr(|| unsafe { libc::fsync(directory.as_raw_fd()) });
    if synced != 0 {
        return Err(atomic_err(format!(
            "目录删除后父目录 fsync 失败 {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

/// 删除可空目录：目录缺失或非空视为无需清理，成功后同步父目录。
pub fn remove_dir_if_empty_synced(path: &Path) -> Result<()> {
    match std::fs::remove_dir(path) {
        Ok(()) => fsync_parent(path),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::DirectoryNotEmpty
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(atomic_err(error.to_string())),
    }
}

pub fn remove_dir_all_synced(path: &Path) -> Result<()> {
    match std::fs::remove_dir_all(path) {
        Ok(()) => fsync_parent(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(atomic_err(error.to_string())),
    }
}

pub fn sync_dir_tree(root: &Path) -> Result<()> {
    if !root.is_dir() {
        return Ok(());
    }
    let mut directories = Vec::new();
    for entry in walkdir::WalkDir::new(root) {
        let entry = entry.map_err(|error| atomic_err(error.to_string()))?;
        if entry.file_type().is_dir() {
            directories.push(entry.path().to_path_buf());
        }
    }
    for directory in directories.into_iter().rev() {
        fsync_dir(&directory)?;
    }
    fsync_parent(root)
}

fn split_under_root<'a>(root: &Path, path: &'a Path) -> Result<(PathBuf, PathBuf)> {
    let normalized_root = crate::pathguard::normalize_absolute(root)?;
    let normalized_path = crate::pathguard::normalize_absolute(path)?;
    let relative = normalized_path.strip_prefix(&normalized_root).map_err(|_| {
        atomic_err(format!(
            "路径不在安装根内: {} (root {})",
            normalized_path.display(),
            normalized_root.display()
        ))
    })?;
    if relative.as_os_str().is_empty() {
        return Err(atomic_err("拒绝替换安装根目录自身".to_string()));
    }
    let parent = relative
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(PathBuf::new);
    let (name_path, _) = single_name(
        Path::new(relative.file_name().ok_or_else(|| {
            atomic_err(format!("目标缺少文件名: {}", normalized_path.display()))
        })?),
        "目标文件名",
    )?;
    Ok((parent, name_path))
}

pub fn open_file_readonly(root: &Path, destination: &Path) -> Result<File> {
    let root_dir = RootDir::open(root)?;
    let (parent, name_path) = split_under_root(root, destination)?;
    let directory = root_dir.open_parent(&parent, false)?;
    let name = single_name(&name_path, "JSON 文件名")?.1;
    let fd = retry_eintr(|| unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    });
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::PermissionDenied
            || matches!(error.raw_os_error(), Some(13) | Some(30))
        {
            return Err(crate::xpkg::coded_err(
                "E_PERMISSION_DENIED",
                "permission",
                None,
                format!("无法安全读取 JSON 文件 {}: {}", destination.display(), error),
            ));
        }
        return Err(atomic_err(format!(
            "无法安全读取 JSON 文件 {}: {}",
            destination.display(),
            error
        )));
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let metadata = file.metadata().map_err(|error| {
        atomic_err(format!(
            "无法检查 JSON 文件类型 {}: {}",
            destination.display(),
            error
        ))
    })?;
    if !metadata.is_file() {
        return Err(atomic_err(format!(
            "JSON 读取目标不是普通文件: {}",
            destination.display()
        )));
    }
    Ok(file)
}

fn stat_at(dir_fd: RawFd, name: &CString) -> std::io::Result<libc::stat> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let rc = retry_eintr(|| unsafe {
        libc::fstatat(
            dir_fd,
            name.as_ptr(),
            &mut stat,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    });
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(stat)
}

fn apply_file_metadata(
    dir_fd: RawFd,
    name: &CString,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> Result<()> {
    let c_path = name;
    let mut fd = retry_eintr(|| unsafe {
        libc::openat(
            dir_fd,
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    });
    if fd < 0 {
        // 只写权限（如 0200）目标无法 O_RDONLY 打开时，回退为 O_WRONLY。
        fd = retry_eintr(|| unsafe {
            libc::openat(
                dir_fd,
                c_path.as_ptr(),
                libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        });
    }
    if fd < 0 {
        return Err(atomic_err(format!(
            "无法打开已替换文件设置属性: {}",
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: fd is a fresh owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    if uid != unsafe { libc::geteuid() } || gid != unsafe { libc::getegid() } {
        let rc = retry_eintr(|| unsafe { libc::fchown(file.as_raw_fd(), uid, gid) });
        if rc != 0 {
            return Err(atomic_err(format!(
                "无法设置文件 owner {}:{}: {}",
                uid,
                gid,
                std::io::Error::last_os_error()
            )));
        }
    }
    let rc = retry_eintr(|| unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) });
    if rc != 0 {
        return Err(atomic_err(format!(
            "无法设置文件 mode {:o}: {}",
            mode,
            std::io::Error::last_os_error()
        )));
    }
    if let Some(seconds) = mtime {
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: seconds.max(0),
                tv_nsec: 0,
            },
        ];
        let rc = retry_eintr(|| unsafe { libc::futimens(file.as_raw_fd(), times.as_ptr()) });
        if rc != 0 {
            return Err(atomic_err(format!(
                "无法设置文件 mtime: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    file.sync_all().map_err(|error| {
        atomic_err(format!(
            "文件元数据 fsync 失败: {}",
            error
        ))
    })?;
    Ok(())
}

fn rename_flag_unsupported(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(libc::EINVAL) | Some(libc::ENOSYS) | Some(libc::EOPNOTSUPP)
    )
}

#[cfg(test)]
fn publish_new_regular(
    staging_dir: &OwnedFd,
    staging_name: &CString,
    dest_dir: &OwnedFd,
    dest_name: &CString,
) -> Result<()> {
    let linked = unsafe {
        libc::linkat(
            staging_dir.as_raw_fd(),
            staging_name.as_ptr(),
            dest_dir.as_raw_fd(),
            dest_name.as_ptr(),
            0,
        )
    };
    if linked != 0 {
        return Err(atomic_err(format!(
            "无法以硬链接原子发布新文件: {}",
            std::io::Error::last_os_error()
        )));
    }
    let removed = unsafe { libc::unlinkat(staging_dir.as_raw_fd(), staging_name.as_ptr(), 0) };
    if removed != 0 {
        let error = std::io::Error::last_os_error();
        let _ = unsafe { libc::unlinkat(dest_dir.as_raw_fd(), dest_name.as_ptr(), 0) };
        return Err(atomic_err(format!("无法清理发布暂存文件: {}", error)));
    }
    Ok(())
}

#[cfg(test)]
fn replace_regular_with_backup(
    staging_dir: &OwnedFd,
    staging_name: &CString,
    dest_dir: &OwnedFd,
    dest_name: &CString,
    expected_identity: Option<FileIdentity>,
) -> Result<()> {
    if expected_identity.is_none() {
        let replaced = unsafe {
            libc::renameat(
                staging_dir.as_raw_fd(),
                staging_name.as_ptr(),
                dest_dir.as_raw_fd(),
                dest_name.as_ptr(),
            )
        };
        if replaced != 0 {
            return Err(atomic_err(format!(
                "无法替换现有文件: {}",
                std::io::Error::last_os_error()
            )));
        }
        return Ok(());
    }

    let expected = expected_identity.unwrap();
    let mut backup = None;
    for attempt in 0..100u32 {
        let candidate = cstring(
            std::ffi::OsStr::new(&format!(".xpn-backup-{}-{}", std::process::id(), attempt)),
            "备份文件名",
        )?;
        let linked = unsafe {
            libc::linkat(
                dest_dir.as_raw_fd(),
                dest_name.as_ptr(),
                dest_dir.as_raw_fd(),
                candidate.as_ptr(),
                0,
            )
        };
        if linked == 0 {
            backup = Some(candidate);
            break;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(atomic_err(format!("无法保存旧文件备份: {}", error)));
        }
    }
    let backup = backup.ok_or_else(|| atomic_err("无法创建唯一旧文件备份".to_string()))?;
    let backup_matches = stat_at(dest_dir.as_raw_fd(), &backup)
        .map(|stat| (stat.st_dev as u64, stat.st_ino as u64) == expected)
        .unwrap_or(false);
    if !backup_matches {
        let _ = unsafe { libc::unlinkat(dest_dir.as_raw_fd(), backup.as_ptr(), 0) };
        return Err(atomic_err("旧文件身份与备份不符，拒绝替换".to_string()));
    }
    let current_matches = stat_at(dest_dir.as_raw_fd(), dest_name)
        .map(|stat| (stat.st_dev as u64, stat.st_ino as u64) == expected)
        .unwrap_or(false);
    if !current_matches {
        let _ = unsafe { libc::unlinkat(dest_dir.as_raw_fd(), backup.as_ptr(), 0) };
        return Err(atomic_err("目标在替换前已变化，拒绝覆盖".to_string()));
    }

    let replaced = unsafe {
        libc::renameat(
            staging_dir.as_raw_fd(),
            staging_name.as_ptr(),
            dest_dir.as_raw_fd(),
            dest_name.as_ptr(),
        )
    };
    if replaced != 0 {
        let error = std::io::Error::last_os_error();
        let _ = unsafe { libc::unlinkat(dest_dir.as_raw_fd(), backup.as_ptr(), 0) };
        return Err(atomic_err(format!("无法替换现有文件: {}", error)));
    }
    let removed = unsafe { libc::unlinkat(dest_dir.as_raw_fd(), backup.as_ptr(), 0) };
    if removed != 0 {
        let error = std::io::Error::last_os_error();
        let _ = unsafe {
            libc::renameat(
                dest_dir.as_raw_fd(),
                backup.as_ptr(),
                dest_dir.as_raw_fd(),
                dest_name.as_ptr(),
            )
        };
        let _ = unsafe { libc::unlinkat(dest_dir.as_raw_fd(), backup.as_ptr(), 0) };
        return Err(atomic_err(format!("无法清理旧文件备份，已恢复旧文件: {}", error)));
    }
    Ok(())
}

fn remove_swapped_old(dir_fd: RawFd, name: &CString) -> std::io::Result<()> {
    let stat = stat_at(dir_fd, name)?;
    let flags = if stat.st_mode & libc::S_IFMT == libc::S_IFDIR {
        libc::AT_REMOVEDIR
    } else {
        0
    };
    let rc = retry_eintr(|| unsafe { libc::unlinkat(dir_fd, name.as_ptr(), flags) });
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// 用新建目录原子替换已存在的文件/符号链接/空目录。
/// 临时目录创建在目标父目录内（同一文件系统），设置属性后通过 RENAME_EXCHANGE
/// 交换；旧对象留在临时名下校验身份后删除，失败则换回。
pub fn replace_with_directory(
    root: &Path,
    destination: &Path,
    expected_identity: FileIdentity,
    mode: u32,
    uid: u32,
    gid: u32,
) -> Result<()> {
    let root_dir = RootDir::open(root)?;
    let (dest_parent, dest_name_path) = split_under_root(root, destination)?;
    let dest_name = single_name(&dest_name_path, "目标目录名")?.1;
    let dest_dir = root_dir.open_parent(&dest_parent, true)?;

    match stat_at(dest_dir.as_raw_fd(), &dest_name) {
        Ok(stat) => {
            if (stat.st_dev as u64, stat.st_ino as u64) != expected_identity {
                return Err(atomic_err(format!(
                    "目标在替换前已被外部替换，拒绝覆盖: {}",
                    destination.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(atomic_err(format!(
                "目标在替换前消失，拒绝替换: {}",
                destination.display()
            )))
        }
        Err(error) => {
            return Err(atomic_err(format!(
                "无法检查目标 {}: {}",
                destination.display(),
                error
            )))
        }
    }

    let pid = std::process::id();
    let mut temp_name: Option<CString> = None;
    for attempt in 0..1000u32 {
        let name = format!(".xpn-dir-{}-{}", pid, attempt);
        let c = cstring(std::ffi::OsStr::new(&name), "临时目录名")?;
        let rc = retry_eintr(|| unsafe { libc::mkdirat(dest_dir.as_raw_fd(), c.as_ptr(), 0o700) });
        if rc == 0 {
            temp_name = Some(c);
            break;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() != std::io::ErrorKind::AlreadyExists {
            return Err(atomic_err(format!("无法创建临时目录: {}", error)));
        }
    }
    let temp_name = temp_name.ok_or_else(|| atomic_err("无法创建唯一临时目录".to_string()))?;

    let outcome = (|| -> Result<()> {
        let fd = unsafe {
            libc::openat(
                dest_dir.as_raw_fd(),
                temp_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(atomic_err(format!(
                "无法打开临时目录设置属性: {}",
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: fd is a fresh owned descriptor.
        let directory = unsafe { File::from_raw_fd(fd) };
        if uid != unsafe { libc::geteuid() } || gid != unsafe { libc::getegid() } {
            let rc = unsafe { libc::fchown(directory.as_raw_fd(), uid, gid) };
            if rc != 0 {
                return Err(atomic_err(format!(
                    "无法设置目录 owner {}:{}: {}",
                    uid,
                    gid,
                    std::io::Error::last_os_error()
                )));
            }
        }
        let rc = unsafe { libc::fchmod(directory.as_raw_fd(), mode as libc::mode_t) };
        if rc != 0 {
            return Err(atomic_err(format!(
                "无法设置目录 mode {:o}: {}",
                mode,
                std::io::Error::last_os_error()
            )));
        }
        directory.sync_all().map_err(|error| {
            atomic_err(format!(
                "目录元数据 fsync 失败 {}: {}",
                destination.display(),
                error
            ))
        })?;
        drop(directory);

        let rc = retry_eintr(|| unsafe {
            libc::renameat2(
                dest_dir.as_raw_fd(),
                temp_name.as_ptr(),
                dest_dir.as_raw_fd(),
                dest_name.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        });
        if rc != 0 {
            return Err(atomic_err(format!(
                "无法原子替换目录 {}: {}",
                destination.display(),
                std::io::Error::last_os_error()
            )));
        }
        let matches = stat_at(dest_dir.as_raw_fd(), &temp_name)
            .map(|stat| (stat.st_dev as u64, stat.st_ino as u64) == expected_identity)
            .unwrap_or(false);
        if !matches {
            let _ = retry_eintr(|| unsafe {
                libc::renameat2(
                    dest_dir.as_raw_fd(),
                    temp_name.as_ptr(),
                    dest_dir.as_raw_fd(),
                    dest_name.as_ptr(),
                    libc::RENAME_EXCHANGE,
                )
            });
            return Err(atomic_err(format!(
                "目标在原子交换期间被外部替换，已回退并拒绝: {}",
                destination.display()
            )));
        }
        if let Err(error) = remove_swapped_old(dest_dir.as_raw_fd(), &temp_name) {
            let _ = retry_eintr(|| unsafe {
                libc::renameat2(
                    dest_dir.as_raw_fd(),
                    temp_name.as_ptr(),
                    dest_dir.as_raw_fd(),
                    dest_name.as_ptr(),
                    libc::RENAME_EXCHANGE,
                )
            });
            return Err(atomic_err(format!(
                "无法清理旧对象 {}（已回退）: {}",
                destination.display(),
                error
            )));
        }
        let sync = retry_eintr(|| unsafe { libc::fsync(dest_dir.as_raw_fd()) });
        if sync != 0 {
            return Err(atomic_err(format!(
                "目录 fsync 失败 {}: {}",
                destination.display(),
                std::io::Error::last_os_error()
            )));
        }
        Ok(())
    })();
    if outcome.is_err() {
        let _ = retry_eintr(|| unsafe {
            libc::unlinkat(dest_dir.as_raw_fd(), temp_name.as_ptr(), libc::AT_REMOVEDIR)
        });
    }
    outcome
}

#[allow(clippy::too_many_arguments)]
pub fn replace_from_staging(
    root: &Path,
    staging: &Path,
    destination: &Path,
    replace_existing: bool,
    expected_identity: Option<FileIdentity>,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
    is_link: bool,
) -> Result<()> {
    replace_from_staging_with_sync(
        root,
        staging,
        destination,
        replace_existing,
        expected_identity,
        mode,
        uid,
        gid,
        mtime,
        is_link,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn replace_from_staging_with_sync(
    root: &Path,
    staging: &Path,
    destination: &Path,
    replace_existing: bool,
    expected_identity: Option<FileIdentity>,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
    is_link: bool,
    deferred_sync: Option<&mut DirectorySync>,
) -> Result<()> {
    let root_dir = RootDir::open(root)?;
    let (staging_parent, staging_name_path) = split_under_root(root, staging)?;
    let (dest_parent, dest_name_path) = split_under_root(root, destination)?;
    let staging_name = single_name(&staging_name_path, "staging 文件名")?.1;
    let dest_name = single_name(&dest_name_path, "目标文件名")?.1;
    let staging_dir = root_dir.open_parent(&staging_parent, false)?;
    let dest_dir = root_dir.open_parent(&dest_parent, true)?;

    if replace_existing {
        if let Some(expected) = expected_identity {
            match stat_at(dest_dir.as_raw_fd(), &dest_name) {
                Ok(stat) => {
                    if (stat.st_dev as u64, stat.st_ino as u64) != expected {
                        return Err(atomic_err(format!(
                            "目标在提交前已被外部替换，拒绝覆盖: {}",
                            destination.display()
                        )));
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    return Err(atomic_err(format!(
                        "目标在提交前消失，拒绝替换: {}",
                        destination.display()
                    )))
                }
                Err(error) => {
                    return Err(atomic_err(format!(
                        "无法检查目标 {}: {}",
                        destination.display(),
                        error
                    )))
                }
            }
        }
        let rc = retry_eintr(|| unsafe {
            libc::renameat2(
                staging_dir.as_raw_fd(),
                staging_name.as_ptr(),
                dest_dir.as_raw_fd(),
                dest_name.as_ptr(),
                libc::RENAME_EXCHANGE,
            )
        });
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if rename_flag_unsupported(&error) {
                return Err(atomic_err(format!(
                    "文件系统不支持 renameat2 RENAME_EXCHANGE，拒绝降级替换 {}: {}",
                    destination.display(),
                    error
                )));
            }
            return Err(atomic_err(format!(
                "无法原子替换 {}: {}",
                destination.display(),
                error
            )));
        }
        // 交换后旧目标位于 staging 路径；验证其身份仍是预期旧对象，若外部在
        // 检查与交换之间替换了目标，则立即换回并拒绝。
        if let Some(expected) = expected_identity {
            let matches = stat_at(staging_dir.as_raw_fd(), &staging_name)
                .map(|stat| (stat.st_dev as u64, stat.st_ino as u64) == expected)
                .unwrap_or(false);
            if !matches {
                let _ = retry_eintr(|| unsafe {
                    libc::renameat2(
                        staging_dir.as_raw_fd(),
                        staging_name.as_ptr(),
                        dest_dir.as_raw_fd(),
                        dest_name.as_ptr(),
                        libc::RENAME_EXCHANGE,
                    )
                });
                return Err(atomic_err(format!(
                    "目标在原子交换期间被外部替换，已回退并拒绝: {}",
                    destination.display()
                )));
            }
        }
        // 删除已换出的旧对象（不跟随链接；空目录使用 AT_REMOVEDIR）。
        if let Err(error) = remove_swapped_old(staging_dir.as_raw_fd(), &staging_name) {
            if error.kind() != std::io::ErrorKind::NotFound {
                let _ = retry_eintr(|| unsafe {
                    libc::renameat2(
                        staging_dir.as_raw_fd(),
                        staging_name.as_ptr(),
                        dest_dir.as_raw_fd(),
                        dest_name.as_ptr(),
                        libc::RENAME_EXCHANGE,
                    )
                });
                return Err(atomic_err(format!(
                    "无法清理旧对象 {}（已回退）: {}",
                    destination.display(),
                    error
                )));
            }
        }
    } else {
        let rc = retry_eintr(|| unsafe {
            libc::renameat2(
                staging_dir.as_raw_fd(),
                staging_name.as_ptr(),
                dest_dir.as_raw_fd(),
                dest_name.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        });
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            let detail = if rename_flag_unsupported(&error) {
                "文件系统不支持 renameat2 RENAME_NOREPLACE，拒绝降级发布"
            } else if error.kind() == std::io::ErrorKind::AlreadyExists {
                "目标在提交前被外部创建，拒绝静默覆盖"
            } else {
                "无法提交暂存文件"
            };
            return Err(atomic_err(format!(
                "{} {}: {}",
                detail,
                destination.display(),
                error
            )));
        }
    }
    if !is_link {
        apply_file_metadata(dest_dir.as_raw_fd(), &dest_name, mode, uid, gid, mtime)?;
    }
    if let Some(batch) = deferred_sync {
        batch.defer(dest_parent.clone(), &dest_dir)?;
        batch.defer(staging_parent.clone(), &staging_dir)?;
    } else {
        let sync = retry_eintr(|| unsafe { libc::fsync(dest_dir.as_raw_fd()) });
        if sync != 0 {
            return Err(atomic_err(format!(
                "目录 fsync 失败 {}: {}",
                destination.display(),
                std::io::Error::last_os_error()
            )));
        }
        if staging_parent != dest_parent {
            let sync = retry_eintr(|| unsafe { libc::fsync(staging_dir.as_raw_fd()) });
            if sync != 0 {
                return Err(atomic_err(format!(
                    "源目录 fsync 失败 {}: {}",
                    staging.display(),
                    std::io::Error::last_os_error()
                )));
            }
        }
    }
    Ok(())
}

/// fd 边界内的原子字节写入（JSON 文件使用）：在已校验的父目录 fd 下
/// openat(O_CREAT|O_EXCL|O_NOFOLLOW) 创建临时文件、fchmod/fstatat 校验后
/// 通过 renameat2 发布，失败时 unlinkat 清理临时对象，全程不按路径二次解析。
pub fn write_bytes_atomic(
    root: &Path,
    destination: &Path,
    data: &[u8],
    default_mode: u32,
    uid: u32,
    gid: u32,
    deferred_sync: Option<&mut DirectorySync>,
) -> Result<()> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let root_dir = RootDir::open(root)?;
    let (parent, name_path) = split_under_root(root, destination)?;
    let name = single_name(&name_path, "目标文件名")?.1;
    let parent_dir = root_dir.open_parent(&parent, true)?;
    let (expected_identity, mode) = match stat_at(parent_dir.as_raw_fd(), &name) {
        Ok(stat) => {
            let kind = stat.st_mode & libc::S_IFMT;
            if kind == libc::S_IFLNK {
                return Err(atomic_err(format!(
                    "JSON 写入目标不能是符号链接: {}",
                    destination.display()
                )));
            }
            if kind != libc::S_IFREG {
                let detail = if kind == libc::S_IFDIR {
                    "Is a directory"
                } else {
                    "unsupported file type"
                };
                return Err(atomic_err(format!(
                    "JSON 写入目标不是普通文件: {} ({})",
                    destination.display(),
                    detail
                )));
            }
            (
                Some((stat.st_dev as u64, stat.st_ino as u64)),
                (stat.st_mode & 0o7777) as u32,
            )
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (None, default_mode),
        Err(error) => {
            return Err(atomic_err(format!(
                "无法观察 JSON 写入目标 {}: {}",
                destination.display(),
                error
            )))
        }
    };
    let pid = std::process::id();
    let target_name = destination
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "json".to_string());
    let mut temp: Option<(PathBuf, CString, File)> = None;
    let mut last_error = None;
    for _ in 0..32 {
        let sequence = COUNTER.fetch_add(1, Ordering::Relaxed);
        let nonce = match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(duration) => duration.as_nanos(),
            Err(_) => sequence as u128,
        };
        let file_name = format!(
            ".{}.tmp-xpn-{}-{}-{}",
            target_name, pid, nonce, sequence
        );
        let candidate = cstring(std::ffi::OsStr::new(&file_name), "临时 JSON 文件名")?;
        let fd = retry_eintr(|| unsafe {
            libc::openat(
                parent_dir.as_raw_fd(),
                candidate.as_ptr(),
                libc::O_WRONLY
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_CLOEXEC,
                0o600 as libc::mode_t,
            )
        });
        if fd >= 0 {
            // SAFETY: fd is a fresh owned descriptor.
            let file = unsafe { File::from_raw_fd(fd) };
            temp = Some((
                parent.join(&file_name),
                candidate,
                file,
            ));
            break;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            last_error = Some(error);
            continue;
        }
        return Err(atomic_err(format!(
            "无法创建临时 JSON 文件 {}: {}",
            destination.display(),
            error
        )));
    }
    let Some((_temp_label, temp_name, mut file)) = temp else {
        return Err(atomic_err(format!(
            "无法创建唯一临时 JSON 文件: {}",
            last_error
                .map(|error| error.to_string())
                .unwrap_or_else(|| "name collision".to_string())
        )));
    };
    let mut published = false;
    let outcome = (|| -> Result<()> {
        file.write_all(data).map_err(|e| atomic_err(e.to_string()))?;
        file.sync_all().map_err(|e| atomic_err(e.to_string()))?;
        drop(file);
        if let Some(expected) = expected_identity {
            let rc = retry_eintr(|| unsafe {
                libc::renameat2(
                    parent_dir.as_raw_fd(),
                    temp_name.as_ptr(),
                    parent_dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::RENAME_EXCHANGE,
                )
            });
            if rc != 0 {
                let error = std::io::Error::last_os_error();
                if rename_flag_unsupported(&error) {
                    return Err(atomic_err(format!(
                        "文件系统不支持 renameat2 RENAME_EXCHANGE，拒绝降级替换 {}: {}",
                        destination.display(),
                        error
                    )));
                }
                return Err(atomic_err(format!(
                    "无法原子替换 {}: {}",
                    destination.display(),
                    error
                )));
            }
            let matches = stat_at(parent_dir.as_raw_fd(), &temp_name)
                .map(|stat| (stat.st_dev as u64, stat.st_ino as u64) == expected)
                .unwrap_or(false);
            if !matches {
                let _ = retry_eintr(|| unsafe {
                    libc::renameat2(
                        parent_dir.as_raw_fd(),
                        temp_name.as_ptr(),
                        parent_dir.as_raw_fd(),
                        name.as_ptr(),
                        libc::RENAME_EXCHANGE,
                    )
                });
                return Err(atomic_err(format!(
                    "目标在原子交换期间被外部替换，已回退并拒绝: {}",
                    destination.display()
                )));
            }
            if let Err(error) = remove_swapped_old(parent_dir.as_raw_fd(), &temp_name) {
                let _ = retry_eintr(|| unsafe {
                    libc::renameat2(
                        parent_dir.as_raw_fd(),
                        temp_name.as_ptr(),
                        parent_dir.as_raw_fd(),
                        name.as_ptr(),
                        libc::RENAME_EXCHANGE,
                    )
                });
                return Err(atomic_err(format!(
                    "无法清理旧对象 {}（已回退）: {}",
                    destination.display(),
                    error
                )));
            }
        } else {
            let rc = retry_eintr(|| unsafe {
                libc::renameat2(
                    parent_dir.as_raw_fd(),
                    temp_name.as_ptr(),
                    parent_dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            });
            if rc != 0 {
                let error = std::io::Error::last_os_error();
                let detail = if rename_flag_unsupported(&error) {
                    "文件系统不支持 renameat2 RENAME_NOREPLACE，拒绝降级发布"
                } else if error.kind() == std::io::ErrorKind::AlreadyExists {
                    "目标在提交前被外部创建，拒绝静默覆盖"
                } else {
                    "无法提交暂存文件"
                };
                return Err(atomic_err(format!(
                    "{} {}: {}",
                    detail,
                    destination.display(),
                    error
                )));
            }
        }
        published = true;
        apply_file_metadata(parent_dir.as_raw_fd(), &name, mode, uid, gid, None)?;
        if let Some(batch) = deferred_sync {
            batch.defer(parent.clone(), &parent_dir)?;
        } else {
            let sync = retry_eintr(|| unsafe { libc::fsync(parent_dir.as_raw_fd()) });
            if sync != 0 {
                return Err(atomic_err(format!(
                    "目录 fsync 失败 {}: {}",
                    destination.display(),
                    std::io::Error::last_os_error()
                )));
            }
        }
        Ok(())
    })();
    if outcome.is_err() && !published {
        let rc = retry_eintr(|| unsafe {
            libc::unlinkat(parent_dir.as_raw_fd(), temp_name.as_ptr(), 0)
        });
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::NotFound {
                let detail = outcome
                    .as_ref()
                    .err()
                    .map(|e| e.message.clone())
                    .unwrap_or_default();
                return Err(atomic_err(format!(
                    "{};清理临时 JSON 文件失败: {}",
                    detail, error
                )));
            }
        }
    }
    outcome
}

/// O2-04：介质目录复制移入 atomic_fs，消除 trustgate→transaction 环边。
pub fn copy_directory_contents(source: &Path, target: &Path) -> crate::xpkg::Result<()> {
    use crate::xpkg::XpkgError;
    let source = source
        .canonicalize()
        .map_err(|e| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &e))?;
    create_dir_all_synced(target)?;
    let target = target
        .canonicalize()
        .map_err(|e| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &e))?;
    if target.starts_with(&source) {
        return crate::xpkg::err_categorized(
            "E_TRANSACTION_FAILED",
            "transaction",
            format!(
                "持久化目标位于介质源目录内,拒绝递归复制: {} -> {}",
                source.display(),
                target.display()
            ),
        );
    }
    for entry in walkdir::WalkDir::new(&source) {
        let entry =
            entry.map_err(|e| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &e))?;
        if entry.file_type().is_file() {
            let rel = entry.path().strip_prefix(source.as_path()).unwrap();
            let destination = target.join(rel);
            copy_file_synced(entry.path(), &destination)?;
        }
    }
    sync_dir_tree(&target)?;
    Ok(())
}

/// O4-03：非 root 边界元数据写入（仅单测覆盖通用路径行为；生产写入走 `set_meta_in`）。
#[cfg(test)]
pub fn set_meta(
    path: &Path,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> crate::xpkg::Result<()> {
    // O4-03：基于解析后的父目录 fd + openat/fchmod/fchown/futimens，父目录替换竞态零外写。
    let (directory, name) = open_io_parent(path, false)?;
    set_meta_with_parent(path, directory, name, mode, uid, gid, mtime)
}

/// 显式 install_root 边界元数据写入：根内父目录逐组件 `O_NOFOLLOW`。
pub fn set_meta_in(
    root: &Path,
    path: &Path,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> crate::xpkg::Result<()> {
    let normalized_root = crate::pathguard::normalize_absolute(root)?;
    let normalized_path = absolute_for_io(path)?;
    if normalized_path == normalized_root {
        let canonical_root = crate::pathguard::canonicalize_root_ancestors(&normalized_root)?;
        let root_dir = RootDir::open(&canonical_root)?;
        return set_meta_fd(path, root_dir.fd.as_raw_fd(), mode, uid, gid, mtime);
    }
    let (directory, name) = open_io_parent_in(root, path, false)?;
    set_meta_with_parent(path, directory, name, mode, uid, gid, mtime)
}

fn set_meta_with_parent(
    path: &Path,
    directory: OwnedFd,
    name: CString,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> crate::xpkg::Result<()> {
    let mut fd = retry_eintr(|| unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    });
    if fd < 0 {
        fd = retry_eintr(|| unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        });
    }
    if fd < 0 {
        return crate::xpkg::err_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!(
                "无法打开 {} 同步元数据: {}",
                path.display(),
                std::io::Error::last_os_error()
            ),
        );
    }
    let file = unsafe { File::from_raw_fd(fd) };
    set_meta_fd(path, file.as_raw_fd(), mode, uid, gid, mtime)
}

fn set_meta_fd(
    path: &Path,
    fd: RawFd,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> crate::xpkg::Result<()> {
    let rc = retry_eintr(|| unsafe { libc::fchmod(fd, mode as libc::mode_t) });
    if rc != 0 {
        return crate::xpkg::err_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!(
                "无法设置 {} 的 mode {:o}: {}",
                path.display(),
                mode,
                std::io::Error::last_os_error()
            ),
        );
    }
    if uid != unsafe { libc::geteuid() } || gid != unsafe { libc::getegid() } {
        let rc = retry_eintr(|| unsafe { libc::fchown(fd, uid, gid) });
        if rc != 0 {
            return crate::xpkg::err_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!(
                    "无法设置 {} 的 owner {}:{}: {}",
                    path.display(),
                    uid,
                    gid,
                    std::io::Error::last_os_error()
                ),
            );
        }
    }
    if let Some(seconds) = mtime {
        let times = [
            libc::timespec {
                tv_sec: 0,
                tv_nsec: libc::UTIME_OMIT,
            },
            libc::timespec {
                tv_sec: seconds.max(0),
                tv_nsec: 0,
            },
        ];
        let rc = retry_eintr(|| unsafe { libc::futimens(fd, times.as_ptr()) });
        if rc != 0 {
            return crate::xpkg::err_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!(
                    "无法设置 {} 的 mtime: {}",
                    path.display(),
                    std::io::Error::last_os_error()
                ),
            );
        }
    }
    let synced = retry_eintr(|| unsafe { libc::fsync(fd) });
    if synced != 0 {
        return crate::xpkg::err_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!(
                "元数据 fsync 失败 {}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn setup() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn symlinked_target_is_not_followed_for_copy_set_meta_and_remove() {
        let temp = setup();
        let root = temp.path();
        let source = root.join("source");
        std::fs::write(&source, "new\n").unwrap();
        let outside = root.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let sentinel = outside.join("victim");
        std::fs::write(&sentinel, "sentinel\n").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&sentinel, &link).unwrap();

        // copy 以原子替换覆盖符号链接本身，不跟随写入外部目标。
        copy_file_synced(&source, &link).unwrap();
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel\n");
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "new\n");

        let link2 = root.join("link2");
        std::os::unix::fs::symlink(&sentinel, &link2).unwrap();
        assert!(set_meta(&link2, 0o600, 0, 0, None).is_err());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel\n");
        remove_file_synced(&link2).unwrap();
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel\n");
        assert!(!link2.exists());
    }

    #[test]
    fn root_scoped_helpers_reject_symlink_parent_inside_root() {
        let temp = setup();
        let base = temp.path();
        let root = base.join("root");
        std::fs::create_dir(&root).unwrap();
        let outside = base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let sentinel = outside.join("victim");
        std::fs::write(&sentinel, "sentinel\n").unwrap();
        std::fs::create_dir(outside.join("tree")).unwrap();
        std::fs::write(outside.join("tree/child"), "outside\n").unwrap();
        let link = root.join("link");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        let source = base.join("source.txt");
        std::fs::write(&source, "new\n").unwrap();

        assert!(copy_file_synced_in(&root, &source, &root.join("link/victim")).is_err());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel\n");
        assert!(set_meta_in(&root, &root.join("link/victim"), 0o600, 0, 0, None).is_err());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel\n");
        assert!(remove_file_synced_in(&root, &root.join("link/victim")).is_err());
        assert!(sentinel.is_file());
        assert!(create_dir_all_synced_in(&root, &root.join("link/newdir")).is_err());
        assert!(!outside.join("newdir").exists());
        assert!(write_file_synced_in(&root, &root.join("link/newfile"), b"x").is_err());
        assert!(!outside.join("newfile").exists());
        assert!(symlink_synced_in(&root, &root.join("link/newlink"), "x").is_err());
        assert!(!outside.join("newlink").exists());
        assert!(remove_dir_all_synced_in(&root, &root.join("link/tree")).is_err());
        assert!(outside.join("tree/child").is_file());
        let valid = root.join("valid");
        std::fs::write(&valid, "a\n").unwrap();
        assert!(rename_in_root(&root, &valid, &root.join("link/victim")).is_err());
        assert!(valid.is_file());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel\n");

        copy_file_synced_in(&root, &source, &root.join("sub/target")).unwrap();
        assert_eq!(std::fs::read_to_string(root.join("sub/target")).unwrap(), "new\n");
        set_meta_in(&root, &root.join("sub/target"), 0o600, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, None).unwrap();
        remove_file_synced_in(&root, &root.join("sub/target")).unwrap();
        assert!(!root.join("sub/target").exists());
        set_meta_in(&root, &root, 0o755, unsafe { libc::geteuid() }, unsafe { libc::getegid() }, None).unwrap();
        let tree = root.join("tree");
        std::fs::create_dir(&tree).unwrap();
        std::fs::write(tree.join("inner"), "inner\n").unwrap();
        std::os::unix::fs::symlink(&outside, tree.join("escape")).unwrap();
        remove_dir_all_synced_in(&root, &tree).unwrap();
        assert!(!tree.exists());
        assert!(sentinel.is_file());
        assert!(outside.join("tree/child").is_file());

        let real_parent = base.join("real-parent");
        std::fs::create_dir(&real_parent).unwrap();
        let alias = base.join("alias");
        std::os::unix::fs::symlink(&real_parent, &alias).unwrap();
        let trusted_root = alias.join("installed");
        std::fs::create_dir(&trusted_root).unwrap();
        copy_file_synced_in(&trusted_root, &source, &trusted_root.join("file")).unwrap();
        assert_eq!(std::fs::read_to_string(real_parent.join("installed/file")).unwrap(), "new\n");
    }

    #[test]
    fn noreplace_rejects_concurrently_created_target() {
        let temp = setup();
        let root = temp.path();
        let staging = root.join("staging.tmp");
        std::fs::write(&staging, "new\n").unwrap();
        let dest = root.join("target");
        std::fs::write(&dest, "external\n").unwrap();
        let error = replace_from_staging(
            root, &staging, &dest, false, None, 0o644, 0, 0, Some(0), false,
        )
        .unwrap_err();
        assert!(error.message.contains("外部创建"), "{}", error.message);
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "external\n");
        assert_eq!(std::fs::read_to_string(&staging).unwrap(), "new\n");
    }

    #[test]
    fn exchange_replaces_existing_target_atomically_and_verifies_identity() {
        let temp = setup();
        let root = temp.path();
        let staging = root.join("staging.tmp");
        std::fs::write(&staging, "new\n").unwrap();
        let dest = root.join("target");
        std::fs::write(&dest, "old\n").unwrap();
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600)).unwrap();
        let identity = identity_of(&dest).unwrap().unwrap();
        replace_from_staging(
            root,
            &staging,
            &dest,
            true,
            Some(identity),
            0o644,
            0,
            0,
            Some(123456),
            false,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "new\n");
        assert_eq!(std::fs::metadata(&dest).unwrap().mode() & 0o777, 0o644);
        assert!(!staging.exists(), "换出的旧对象应被清理");

        // identity mismatch: externally replaced target must be refused
        std::fs::write(&staging, "new2\n").unwrap();
        std::fs::write(&dest, "external\n").unwrap();
        let wrong_identity = (identity.0, identity.1 + 999999);
        let error = replace_from_staging(
            root,
            &staging,
            &dest,
            true,
            Some(wrong_identity),
            0o644,
            0,
            0,
            None,
            false,
        )
        .unwrap_err();
        assert!(error.message.contains("外部替换"), "{}", error.message);
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "external\n");
    }

    #[test]
    fn symlink_parent_component_is_rejected() {
        let temp = setup();
        let root = temp.path().join("root");
        std::fs::create_dir_all(root.join("inside")).unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let staging = root.join("staging.tmp");
        std::fs::write(&staging, "new\n").unwrap();
        let dest = root.join("link/target");
        let error = replace_from_staging(
            &root, &staging, &dest, false, None, 0o644, 0, 0, None, false,
        )
        .unwrap_err();
        assert!(error.message.contains("符号链接") || error.message.contains("路径组件"), "{}", error.message);
        assert!(!outside.join("target").exists(), "不得写到根外");
    }

    #[test]
    fn replace_with_directory_atomically_replaces_file_and_self_heals_on_mismatch() {
        let temp = setup();
        let root = temp.path();
        let dest = root.join("target");
        std::fs::write(&dest, "old\n").unwrap();
        let identity = identity_of(&dest).unwrap().unwrap();
        replace_with_directory(root, &dest, identity, 0o755, 0, 0).unwrap();
        let meta = std::fs::symlink_metadata(&dest).unwrap();
        assert!(meta.is_dir());
        assert_eq!(meta.permissions().mode() & 0o777, 0o755);
        let leftovers: Vec<_> = std::fs::read_dir(root)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(".xpn-dir-"))
            .collect();
        assert!(leftovers.is_empty(), "临时目录应清理");

        // identity mismatch: refuse and keep existing content
        std::fs::remove_dir(&dest).unwrap();
        std::fs::write(&dest, "new-file\n").unwrap();
        let current = identity_of(&dest).unwrap().unwrap();
        let stale = (current.0, current.1 + 999999);
        let error = replace_with_directory(root, &dest, stale, 0o755, 0, 0).unwrap_err();
        assert!(error.message.contains("外部替换"), "{}", error.message);
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "new-file\n");
    }

    #[test]
    fn exchange_replaces_empty_directory_with_file_and_cleans_it() {
        let temp = setup();
        let root = temp.path();
        let staging = root.join("staging.tmp");
        std::fs::write(&staging, "new\n").unwrap();
        let dest = root.join("target");
        std::fs::create_dir(&dest).unwrap();
        let identity = identity_of(&dest).unwrap().unwrap();
        replace_from_staging(
            root, &staging, &dest, true, Some(identity), 0o644, 0, 0, None, false,
        )
        .unwrap();
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "new\n");
        assert!(!staging.exists());
    }

    #[test]
    fn exchange_handles_symlink_target_without_following() {
        let temp = setup();
        let root = temp.path();
        let staging = root.join("staging.tmp");
        std::os::unix::fs::symlink("../new-target", &staging).unwrap();
        let dest = root.join("target");
        std::fs::write(&dest, "old\n").unwrap();
        let identity = identity_of(&dest).unwrap().unwrap();
        replace_from_staging(
            root,
            &staging,
            &dest,
            true,
            Some(identity),
            0o777,
            0,
            0,
            None,
            true,
        )
        .unwrap();
        assert!(dest.is_symlink());
        assert_eq!(std::fs::read_link(&dest).unwrap().to_string_lossy(), "../new-target");
        assert!(!staging.exists());
    }

    #[test]
    fn regular_fallback_publishes_new_and_replaces_existing_safely() {
        let temp = setup();
        let root_dir = RootDir::open(temp.path()).unwrap();
        let staging_name = single_name(Path::new("staging"), "staging").unwrap().1;
        let new_name = single_name(Path::new("new"), "new").unwrap().1;
        let existing_name = single_name(Path::new("existing"), "existing").unwrap().1;
        std::fs::write(temp.path().join("staging"), "new\n").unwrap();
        publish_new_regular(&root_dir.fd, &staging_name, &root_dir.fd, &new_name).unwrap();
        assert_eq!(std::fs::read_to_string(temp.path().join("new")).unwrap(), "new\n");
        assert!(!temp.path().join("staging").exists());

        std::fs::write(temp.path().join("existing"), "old\n").unwrap();
        std::fs::write(temp.path().join("staging"), "replacement\n").unwrap();
        let identity = identity_of(&temp.path().join("existing")).unwrap();
        replace_regular_with_backup(
            &root_dir.fd,
            &staging_name,
            &root_dir.fd,
            &existing_name,
            identity,
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(temp.path().join("existing")).unwrap(),
            "replacement\n"
        );
        assert!(!temp.path().join("staging").exists());
        assert!(!temp.path().join(".xpn-backup-0").exists());
    }

    #[test]
    fn deferred_sync_deduplicates_directories_and_clears_after_sync() {
        let temp = setup();
        let mut batch = DirectorySync::new();
        let parent = RootDir::open(temp.path()).unwrap();
        batch.defer(temp.path().to_path_buf(), &parent.fd).unwrap();
        batch.defer(temp.path().to_path_buf(), &parent.fd).unwrap();
        assert_eq!(batch.directories.len(), 1);
        batch.sync_all().unwrap();
        assert!(batch.directories.is_empty());
    }

    #[test]
    fn deferred_sync_keys_by_directory_identity_and_replaces_same_path() {
        let temp = setup();
        let first_dir = temp.path().join("first");
        let second_dir = temp.path().join("second");
        std::fs::create_dir(&first_dir).unwrap();
        std::fs::create_dir(&second_dir).unwrap();
        let first = RootDir::open(&first_dir).unwrap();
        let second = RootDir::open(&second_dir).unwrap();
        let first_identity = fstat_identity(first.fd.as_raw_fd()).unwrap();
        let second_identity = fstat_identity(second.fd.as_raw_fd()).unwrap();
        assert_ne!(first_identity, second_identity);

        let mut batch = DirectorySync::new();
        batch
            .defer(PathBuf::from("same/path"), &first.fd)
            .unwrap();
        // 同一路径被另一目录对象替换后不得复用旧 fd。
        batch
            .defer(PathBuf::from("same/path"), &second.fd)
            .unwrap();
        assert_eq!(batch.pending_len(), 1);
        assert_eq!(
            batch
                .directories
                .get(Path::new("same/path"))
                .unwrap()
                .identity,
            second_identity
        );

        // 同一目录对象经不同路径别名去重。
        batch
            .defer(PathBuf::from("alias/path"), &second.fd)
            .unwrap();
        assert_eq!(batch.pending_len(), 1);
        batch.sync_all().unwrap();
        assert_eq!(batch.pending_len(), 0);
    }

    #[test]
    fn deferred_sync_partial_failure_retains_unsynced_entries_for_retry() {
        let temp = setup();
        let a = temp.path().join("a");
        let b = temp.path().join("b");
        std::fs::create_dir(&a).unwrap();
        std::fs::create_dir(&b).unwrap();
        let da = RootDir::open(&a).unwrap();
        let db = RootDir::open(&b).unwrap();
        let mut batch = DirectorySync::new();
        batch.defer(PathBuf::from("a"), &da.fd).unwrap();
        batch.defer(PathBuf::from("b"), &db.fd).unwrap();
        set_test_fail_dir_sync(Some("b"));
        let error = batch.sync_all().unwrap_err();
        set_test_fail_dir_sync(None);
        assert!(error.message.contains("b"), "{}", error.message);
        assert_eq!(batch.pending_len(), 1, "已成功项移除，失败及剩余项保留");
        assert!(batch.directories.contains_key(Path::new("b")));
        batch.sync_all().unwrap();
        assert_eq!(batch.pending_len(), 0);
    }

    #[test]
    fn regular_fallback_never_overwrites_a_newly_created_target() {
        let temp = setup();
        let root_dir = RootDir::open(temp.path()).unwrap();
        let staging_name = single_name(Path::new("staging"), "staging").unwrap().1;
        let target_name = single_name(Path::new("target"), "target").unwrap().1;
        std::fs::write(temp.path().join("staging"), "new\n").unwrap();
        std::fs::write(temp.path().join("target"), "external\n").unwrap();

        assert!(publish_new_regular(&root_dir.fd, &staging_name, &root_dir.fd, &target_name).is_err());
        assert_eq!(
            std::fs::read_to_string(temp.path().join("target")).unwrap(),
            "external\n"
        );
        assert!(temp.path().join("staging").exists());
    }

    #[test]
    fn synced_directory_and_file_helpers_persist_expected_content() {
        let temp = setup();
        let nested = temp.path().join("a/b/c");
        create_dir_all_synced(&nested).unwrap();
        assert!(nested.is_dir());
        let source = temp.path().join("source.txt");
        let target = nested.join("target.txt");
        std::fs::write(&source, "payload\n").unwrap();
        copy_file_synced(&source, &target).unwrap();
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "payload\n");
        write_file_synced(&nested.join("written.txt"), b"written\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(nested.join("written.txt")).unwrap(),
            "written\n"
        );
    }
}
