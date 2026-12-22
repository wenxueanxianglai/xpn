use crate::xpkg::{Result, XpkgError};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

pub enum LockKind {
    Action,
    State,
}

pub struct FileLock {
    _file: File,
}

impl FileLock {
    pub fn acquire(path: &Path, kind: LockKind) -> Result<Self> {
        if std::fs::symlink_metadata(path)
            .map(|metadata| metadata.file_type().is_symlink())
            .unwrap_or(false)
        {
            return Err(XpkgError::new_categorized("E_LOCK_FAILED", "lock", format!(
                "锁路径不能是符号链接: {}",
                path.display()
            )));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| XpkgError::io_categorized("E_LOCK_FAILED", "lock", &error, format!("无法打开锁 {}: {}", path.display(), error)))?;
        // 负责人决策（2026-12-16，任务书 §2.2）：同一个 install_root 的进程级
        // 互斥锁获取失败必须立即拒绝，绝不等待。状态锁与动作锁均使用 LOCK_NB。
        let operation = libc::LOCK_EX | libc::LOCK_NB;
        // SAFETY: file owns a valid descriptor for the whole FileLock lifetime.
        let result = unsafe { libc::flock(file.as_raw_fd(), operation) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            let message = match kind {
                LockKind::Action => format!("另一个动作正在执行: {}", path.display()),
                LockKind::State => format!(
                    "另一个 xpn 进程正在处理此安装根，立即拒绝: {}",
                    path.display()
                ),
            };
            if error.kind() != std::io::ErrorKind::WouldBlock {
                return Err(XpkgError::io_categorized("E_LOCK_FAILED", "lock", &error, format!("{}: {}", message, error)));
            }
            return Err(match kind {
                LockKind::State => crate::xpkg::coded_err(
                    "E_LOCK_BUSY",
                    "lock",
                    Some("install_root"),
                    message,
                ),
                LockKind::Action => crate::xpkg::coded_err(
                    "E_ACTION_LOCK_BUSY",
                    "lock",
                    None,
                    message,
                ),
            });
        }
        // 只有在成功获得锁后才写入持有者 PID；获取失败路径不修改锁文件。
        file.set_len(0)
            .and_then(|_| file.write_all(std::process::id().to_string().as_bytes()))
            .map_err(|error| XpkgError::io_categorized("E_LOCK_FAILED", "lock", &error, format!("无法写入锁 {}: {}", path.display(), error)))?;
        Ok(Self { _file: file })
    }
}
