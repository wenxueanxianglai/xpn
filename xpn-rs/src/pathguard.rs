//! install_root 路径边界。
//!
//! 派生结果已经决定“应当写哪里”；本模块是第二道边界：任何实际文件系统操作
//! 之前都必须证明目标仍在 install_root 内，且中间目录没有通过符号链接逃逸。
//!
//! 规则：
//! 1. 路径必须是绝对路径；`.`/`..`/重复分隔符先做词法规范化，`..` 不得越过根；
//! 2. 词法结果必须等于 install_root 或位于其下；
//! 3. 目标父目录的“真实路径”（`canonicalize`，会解析符号链接）必须仍在
//!    install_root 的真实路径内；父目录不存在时沿最近存在祖先解析；
//! 4. 目录操作还要求目标自身（若已存在）真实路径不越界。

use crate::xpkg::{self, Result};
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PathGuard {
    lexical_root: PathBuf,
    canonical_root: PathBuf,
}

impl PathGuard {
    pub fn new(root: &Path) -> Result<Self> {
        reject_symlink_root(root)?;
        let lexical_root = normalize_absolute(root)?;
        let canonical_root = canonicalize_existing(&lexical_root);
        Ok(Self {
            lexical_root,
            canonical_root,
        })
    }

    /// 写入/替换目标：父目录不得越界；目标本身既可以是文件也可以是符号链接
    /// （后续以 `remove_file` + `rename` 替换链接本身，不跟随）。
    pub fn check_target(&self, path: &str) -> Result<PathBuf> {
        let normalized = self.normalize_in_root(path)?;
        if normalized == self.lexical_root {
            return Ok(normalized);
        }
        let parent = normalized
            .parent()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_PATH_INVALID", "path", format!("路径没有父目录: {}", path)))?;
        self.ensure_parent_inside(parent, path)?;
        Ok(normalized)
    }

    /// 目录操作：父目录与目标自身（若已存在）都必须真实位于根内，
    /// 防止 `create_dir_all` 跟随符号链接写到根外。
    pub fn check_directory(&self, path: &str) -> Result<PathBuf> {
        let normalized = self.normalize_in_root(path)?;
        if normalized == self.lexical_root {
            return Ok(normalized);
        }
        let parent = normalized
            .parent()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_PATH_INVALID", "path", format!("路径没有父目录: {}", path)))?;
        self.ensure_parent_inside(parent, path)?;
        if std::fs::symlink_metadata(&normalized).is_ok() {
            self.ensure_real_inside(&normalized, path)?;
        }
        Ok(normalized)
    }

    /// 删除操作：删除的是目录项本身；父目录不得越界。
    pub fn check_removal(&self, path: &str) -> Result<PathBuf> {
        let normalized = self.normalize_in_root(path)?;
        if normalized == self.lexical_root {
            return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!("拒绝删除 install_root 本身: {}", path));
        }
        let parent = normalized
            .parent()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_PATH_INVALID", "path", format!("路径没有父目录: {}", path)))?;
        self.ensure_parent_inside(parent, path)?;
        Ok(normalized)
    }

    /// 词法规范化 + 根内判定。
    pub fn normalize_in_root(&self, path: &str) -> Result<PathBuf> {
        let normalized = normalize_absolute(Path::new(path))?;
        if !self.contains(&normalized) {
            return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!(
                "路径越界: {} 不在 install_root {} 内",
                path,
                self.lexical_root.display()
            ));
        }
        Ok(normalized)
    }

    fn contains(&self, path: &Path) -> bool {
        if self.lexical_root == Path::new("/") {
            return path.is_absolute();
        }
        path == self.lexical_root || path.starts_with(&self.lexical_root)
    }

    fn ensure_parent_inside(&self, parent: &Path, original: &str) -> Result<()> {
        let real = canonicalize_existing(parent);
        if real != self.canonical_root && !real.starts_with(&self.canonical_root) {
            return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!(
                "路径经符号链接逃逸 install_root: {} -> {}",
                original,
                real.display()
            ));
        }
        // canonicalize_existing 在“悬空符号链接”场景会回退到最近存在祖先，
        // 掩盖逃逸意图；这里逐段检查符号链接，目标缺失也归一化为路径逃逸。
        let relative = parent
            .strip_prefix(&self.lexical_root)
            .unwrap_or(Path::new(""));
        let mut current = self.lexical_root.clone();
        for component in relative.components() {
            current.push(component);
            let Ok(metadata) = std::fs::symlink_metadata(&current) else {
                continue;
            };
            if !metadata.file_type().is_symlink() {
                continue;
            }
            match std::fs::canonicalize(&current) {
                Ok(target)
                    if target == self.canonical_root
                        || target.starts_with(&self.canonical_root) => {}
                Ok(target) => {
                    return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!(
                        "路径经符号链接逃逸 install_root: {} -> {}",
                        original,
                        target.display()
                    ))
                }
                Err(_) => {
                    return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!(
                        "路径经符号链接逃逸 install_root: {} -> {}（链接目标不存在）",
                        original,
                        current.display()
                    ))
                }
            }
        }
        Ok(())
    }

    fn ensure_real_inside(&self, target: &Path, original: &str) -> Result<()> {
        let real = canonicalize_existing(target);
        if real != self.canonical_root && !real.starts_with(&self.canonical_root) {
            return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!(
                "路径经符号链接逃逸 install_root: {} -> {}",
                original,
                real.display()
            ));
        }
        Ok(())
    }
}

/// 负责人决策 8：根 `/` 安装不受支持，写入口与计划入口明确拒绝。
pub fn reject_root_install(root: &Path) -> Result<()> {
    if normalize_absolute(root)? == Path::new("/") {
        return crate::xpkg::err_categorized("E_PATH_INVALID", "path", 
            "不支持将 / 作为 install_root（负责人决策：根目录安装不受支持，请使用专用安装根）"
                .to_string(),
        );
    }
    Ok(())
}

/// 负责人决策 5 A：仅解析可信根祖先的符号链接，保留根自身与根下组件不跟随。
pub fn canonicalize_root_ancestors(root: &Path) -> Result<PathBuf> {
    let normalized = normalize_absolute(root)?;
    if normalized == Path::new("/") {
        return Ok(normalized);
    }
    let parent = normalized.parent().unwrap_or_else(|| Path::new("/"));
    let name = normalized
        .file_name()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_PATH_INVALID", "path", format!("根路径缺少名称: {}", normalized.display())))?;
    Ok(canonicalize_ancestor_chain(parent)?.join(name))
}

/// 解析路径中已存在祖先的符号链接，保留末尾组件（不跟随最终目标）。
pub fn canonicalize_ancestor_chain(path: &Path) -> Result<PathBuf> {
    let normalized = normalize_absolute(path)?;
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let mut current = normalized.clone();
    loop {
        if current == Path::new("/") {
            let mut result = current;
            for component in tail.iter().rev() {
                result.push(component);
            }
            return Ok(result);
        }
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() && !current.exists() {
                    return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!(
                        "路径包含悬空符号链接祖先: {}",
                        current.display()
                    ));
                }
                if current.exists() {
                    let real = std::fs::canonicalize(&current).map_err(|error| {
                        xpkg::XpkgError::new_categorized("E_PATH_INVALID", "path", format!(
                            "无法解析路径祖先 {}: {}",
                            current.display(),
                            error
                        ))
                    })?;
                    let mut result = real;
                    for component in tail.iter().rev() {
                        result.push(component);
                    }
                    return Ok(result);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => {}
            Err(error) => return Err(xpkg::XpkgError::from_io_error("E_PATH_INVALID", "path", &error)),
        }
        if let Some(name) = current.file_name() {
            tail.push(name.to_os_string());
        }
        current = current
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("/"));
    }
}

/// JSON/状态 I/O 的可信路径解析：
/// - 位于 `.xpn` 状态树内：只规范化安装根祖先，根与 `.xpn` 以下逐组件 O_NOFOLLOW；
/// - 其他路径：解析已存在祖先符号链接，保留最终组件由 O_NOFOLLOW 拒绝符号链接目标。
pub fn resolve_trusted_io_path(path: &Path) -> Result<(PathBuf, PathBuf)> {
    let normalized = normalize_absolute(path)?;
    let mut prefix = PathBuf::from("/");
    let components: Vec<std::ffi::OsString> = normalized
        .components()
        .filter_map(|component| match component {
            std::path::Component::Normal(name) => Some(name.to_os_string()),
            _ => None,
        })
        .collect();
    let mut split_at = None;
    for (index, name) in components.iter().enumerate() {
        if name == ".xpn" {
            split_at = Some(index);
            break;
        }
        prefix.push(name);
    }
    if let Some(index) = split_at {
        let root = canonicalize_root_ancestors(&prefix)?;
        let mut real = root.clone();
        for name in &components[index..] {
            real.push(name);
        }
        return Ok((root, real));
    }
    let parent = normalized.parent().unwrap_or_else(|| Path::new("/"));
    let resolved_parent = canonicalize_ancestor_chain(parent)?;
    let name = normalized
        .file_name()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_PATH_INVALID", "path", format!("路径缺少名称: {}", normalized.display())))?;
    Ok((PathBuf::from("/"), resolved_parent.join(name)))
}

/// IOD-013：拒绝任何符号链接 install_root，要求真实路径。
pub fn reject_symlink_root(root: &Path) -> Result<()> {
    if let Ok(metadata) = std::fs::symlink_metadata(root) {
        if metadata.file_type().is_symlink() {
            return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!(
                "install_root 不能是符号链接，必须提供真实路径: {}",
                root.display()
            ));
        }
    }
    Ok(())
}

/// 绝对路径词法规范化；`..` 越过 `/` 视为非法。
pub fn normalize_absolute(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!("路径必须是绝对路径: {}", path.display()));
    }
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir => stack.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack.pop().is_none() {
                    return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!("路径越界: {}", path.display()));
                }
            }
            Component::Normal(part) => stack.push(part.to_os_string()),
            Component::Prefix(_) => {
                return crate::xpkg::err_categorized("E_PATH_INVALID", "path", format!("不支持的路径前缀: {}", path.display()));
            }
        }
    }
    let mut normalized = PathBuf::from("/");
    for part in stack {
        normalized.push(part);
    }
    Ok(normalized)
}

/// 解析符号链接后的真实路径；不存在的尾部保留词法形式。
pub fn canonicalize_existing(path: &Path) -> PathBuf {
    if let Ok(real) = std::fs::canonicalize(path) {
        return real;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if parent != path => canonicalize_existing(parent).join(name),
        _ => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexical_normalization_rejects_escape() {
        assert_eq!(
            normalize_absolute(Path::new("/a/./b//c")).unwrap(),
            PathBuf::from("/a/b/c")
        );
        assert_eq!(
            normalize_absolute(Path::new("/a/b/../c")).unwrap(),
            PathBuf::from("/a/c")
        );
        assert!(normalize_absolute(Path::new("/../etc/passwd")).is_err());
        assert!(normalize_absolute(Path::new("relative")).is_err());
    }

    #[test]
    fn guard_requires_containment() {
        let temp = tempfile::tempdir().unwrap();
        let guard = PathGuard::new(temp.path()).unwrap();
        assert!(guard.check_target("/etc/passwd").is_err());
        assert!(guard
            .check_target(&format!("{}/ok", temp.path().display()))
            .is_ok());
    }

    #[test]
    fn guard_rejects_parent_symlink_escape() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let guard = PathGuard::new(&root).unwrap();
        assert!(guard
            .check_target(&format!("{}/link/pwn", root.display()))
            .is_err());
        assert!(guard
            .check_directory(&format!("{}/link/sub", root.display()))
            .is_err());
    }
}
