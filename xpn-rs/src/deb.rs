//! as=deb 策略:xpkg → deb 物化 → dpkg 安装(副本走 --root + --admindir)。

use crate::contract::{Contract, PackageSpec};
use crate::xpkg::read_strict_hashes as read_hashes_strict;
use crate::xpkg::{Result, Xpkg, XpkgError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};

pub(crate) fn os_codename() -> String {
    if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("VERSION_CODENAME=") {
                return v.trim().trim_matches('"').to_string();
            }
        }
    }
    "jammy".to_string()
}

/// 统一为所有 dpkg 系子进程固定 C locale，避免 stderr 被本地化影响状态判定。
fn dpkg_command(program: &str) -> std::process::Command {
    let mut command = std::process::Command::new(program);
    command.env("LC_ALL", "C").env("LANG", "C");
    command
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DebControlMetadata {
    pub name: String,
    pub version: String,
    pub arch: String,
    pub codename: String,
    pub maintainer: String,
    pub description: String,
    pub pkg_type: String,
}

impl DebControlMetadata {
    pub(crate) fn from_xpkg(xpkg: &Xpkg) -> Result<Self> {
        Ok(Self {
            name: xpkg.name.clone(),
            version: xpkg.version.clone(),
            arch: xpkg.arch.clone().unwrap_or_else(|| "amd64".to_string()),
            codename: xpkg.codename.clone(),
            maintainer: xpkg
                .maintainer
                .clone()
                .unwrap_or_else(|| "xpn <xpn@localhost.localdomain>".to_string()),
            description: xpkg.description.clone().unwrap_or_else(|| xpkg.name.clone()),
            pkg_type: xpkg.pkg_type.clone(),
        })
    }

    pub(crate) fn validate_against(&self, package: &PackageSpec) -> Result<()> {
        if self.name != package.name
            || self.version != package.version
            || self.arch != package.arch
            || self.pkg_type != package.pkg_type
        {
            return Err(XpkgError::new_categorized(
                "E_DEB_FAILED",
                "deb",
                format!("DEB control 元数据与 Contract 不一致: {}", package.instance_id),
            ));
        }
        Ok(())
    }
}

pub fn deb_package_name(xpkg: &Xpkg) -> String {
    xpkg.instance_id
        .as_deref()
        .map(deb_name_for_instance)
        .unwrap_or_else(|| xpkg.name.clone())
}

pub fn deb_name_for_instance(id: &str) -> String {
    let scope = if id.contains('/') {
        id.split('/').next().unwrap().replace(['.', '_'], "-")
    } else {
        "shared".into()
    };
    let suffix = &crate::xpkg::sha256_bytes(id.as_bytes())[..12];
    format!("xpn-{}-{}", scope, suffix)
}

pub(crate) fn build_deb_spec(
    contract: &Contract,
    instance_id: &str,
    meta: &DebControlMetadata,
    probe_names: &BTreeSet<String>,
    entries: Vec<crate::deb_builder::DebPayloadEntry>,
) -> Result<crate::deb_builder::DebBuildSpec> {
    let package = contract
        .packages
        .iter()
        .find(|package| package.instance_id == instance_id)
        .ok_or_else(|| XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("契约缺少实例: {}", instance_id)))?;
    meta.validate_against(package)?;
    let codename = os_codename();
    let depends = crate::deb_builder::render_depends(contract, instance_id, probe_names, &codename)?;
    let conffiles = contract
        .conffiles
        .iter()
        .filter(|conffile| conffile.instance_id == instance_id)
        .map(|conffile| crate::deb_builder::conffile_path(&package.logical_prefix, &conffile.path))
        .collect();
    let mut declared_dirs: BTreeMap<String, (u32, u32, u32)> = BTreeMap::new();
    for directory in contract
        .directories
        .iter()
        .filter(|directory| directory.instance_id == instance_id)
    {
        let full = crate::deb_builder::join_prefix(&package.logical_prefix, &directory.path);
        if full.is_empty() {
            continue;
        }
        let path = crate::deb_builder::validate_entry_path(&full, "E_DEB_FAILED", "deb")?;
        declared_dirs.insert(
            path,
            (directory.mode & 0o7777, directory.uid, directory.gid),
        );
    }
    let entries = crate::deb_builder::complete_deb_entries(
        entries,
        &package.logical_prefix,
        &declared_dirs,
        "E_DEB_FAILED",
        "deb",
    )?;
    Ok(crate::deb_builder::DebBuildSpec {
        package: deb_name_for_instance(instance_id),
        version: format!("{}-0{}", package.version, codename),
        architecture: package.arch.clone(),
        maintainer: meta.maintainer.clone(),
        description: meta.description.clone(),
        section: "misc".to_string(),
        priority: "optional".to_string(),
        depends: if depends.is_empty() { None } else { Some(depends) },
        conffiles,
        instance_id: instance_id.to_string(),
        logical_prefix: package.logical_prefix.clone(),
        pkg_type: package.pkg_type.clone(),
        scope: crate::xpkg::instance_scope(instance_id).map(str::to_string),
        codename: meta.codename.clone(),
        deployment_id: contract.deployment_id.clone(),
        entries,
    })
}

fn apply_contract_metadata(
    path: &Path,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: Option<i64>,
) -> Result<()> {
    if let Some(seconds) = mtime {
        let file = std::fs::File::options()
            .write(true)
            .open(path)
            .map_err(|error| XpkgError::io_categorized("E_DEB_FAILED", "deb", &error, format!("无法设置 {} mtime: {}", path.display(), error)))?;
        file.set_modified(UNIX_EPOCH + Duration::from_secs(seconds.max(0) as u64))
            .map_err(|error| XpkgError::io_categorized("E_DEB_FAILED", "deb", &error, format!("无法设置 {} mtime: {}", path.display(), error)))?;
    }
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| XpkgError::io_categorized("E_DEB_FAILED", "deb", &error, format!("无法设置 {} 权限: {}", path.display(), error)))?;
    if uid != unsafe { libc::geteuid() } || gid != unsafe { libc::getegid() } {
        let path_c = std::ffi::CString::new(path.to_string_lossy().as_bytes())
            .map_err(|_| XpkgError::new_categorized("E_DEB_FAILED", "deb", "deb 路径包含 NUL".to_string()))?;
        let result = unsafe { libc::chown(path_c.as_ptr(), uid, gid) };
        if result != 0 {
            return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
                "无法设置 {} owner {}:{}: {}",
                path.display(),
                uid,
                gid,
                std::io::Error::last_os_error()
            ));
        }
    }
    Ok(())
}

/// 把 .zxp 按 Contract/Plan 规范物化为 .deb（与独立 strategy 共用 deb_builder）。
pub fn materialize_deb(
    package_path: &Path,
    xpkg: &Xpkg,
    contract: &Contract,
    instance_id: &str,
    probe_names: &BTreeSet<String>,
) -> Result<tempfile::TempPath> {
    let workdir = tempfile::tempdir().map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    let target = workdir.path().join("package.deb");
    let hashes: Value = read_hashes_strict(package_path)?;
    crate::xpkg::validate_payload_hashes(&hashes)?;
    let meta = DebControlMetadata::from_xpkg(xpkg)?;
    let package = contract
        .packages
        .iter()
        .find(|package| package.instance_id == instance_id)
        .ok_or_else(|| XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("契约缺少实例: {}", instance_id)))?;
    meta.validate_against(package)?;
    let logical_prefix = package.logical_prefix.clone();
    let logical_pairs = crate::contract::substitution_pairs(instance_id, &logical_prefix)?;
    let mut entries = Vec::new();
    let file = std::fs::File::open(package_path)
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    crate::xpkg::check_container_comment(archive.comment(), crate::xpkg::Container::Zxp, package_path)?;
    crate::xpkg::validate_zip_archive(&mut archive, package_path)?;
    for entry in contract.entries.iter().filter(|entry| entry.instance_id == instance_id) {
        let path = crate::deb_builder::join_prefix(&logical_prefix, &entry.path);
        match entry.kind.as_str() {
            "file" => {
                let source = entry.source.as_ref().ok_or_else(|| {
                    XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("契约文件条目缺少来源: {}", entry.path))
                })?;
                let mut member = archive.by_name(&source.member).map_err(|_| {
                    XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("包内缺少 {}", source.member))
                })?;
                let mut raw = Vec::new();
                std::io::Read::read_to_end(&mut member, &mut raw)
                    .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
                let data = if entry.substitute {
                    crate::contract::substitute_bytes(&raw, &logical_pairs).0
                } else {
                    raw
                };
                let sha = crate::xpkg::sha256_bytes(&data);
                if entry.sha256_final.as_deref() != Some(sha.as_str()) {
                    return Err(XpkgError::new_categorized(
                        "E_DEB_FAILED",
                        "deb",
                        format!("DEB payload 摘要与 Contract 不一致: {} 期望 {:?} 实际 {}", entry.path, entry.sha256_final, sha),
                    ));
                }
                entries.push(crate::deb_builder::DebPayloadEntry {
                    path,
                    kind: "file".to_string(),
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    target: None,
                    data: Some(data),
                });
            }
            "link" => {
                entries.push(crate::deb_builder::DebPayloadEntry {
                    path,
                    kind: "symlink".to_string(),
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    target: entry.target.clone(),
                    data: None,
                });
            }
            other => {
                return Err(XpkgError::new_categorized(
                    "E_DEB_FAILED",
                    "deb",
                    format!("Contract 条目类型不受 DEB 物化支持: {} {}", other, entry.path),
                ))
            }
        }
    }
    for directory in contract.directories.iter().filter(|directory| directory.instance_id == instance_id) {
        if directory.path.is_empty() {
            continue;
        }
        entries.push(crate::deb_builder::DebPayloadEntry {
            path: crate::deb_builder::join_prefix(&logical_prefix, &directory.path),
            kind: "dir".to_string(),
            mode: directory.mode,
            uid: directory.uid,
            gid: directory.gid,
            target: None,
            data: None,
        });
    }
    let spec = build_deb_spec(contract, instance_id, &meta, probe_names, entries)?;
    crate::deb_builder::build_deb(&spec, &target, workdir.path(), "E_DEB_FAILED", "deb")?;
    let keep = tempfile::Builder::new()
        .prefix("xpn-")
        .suffix(".deb")
        .tempfile()
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    std::fs::copy(&target, keep.path()).map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    Ok(keep.into_temp_path())
}

/// dpkg 安装统一 DEB（逻辑前缀内容）后，将需替换的已安装文件原子重定位为物理目标前缀内容。
pub fn relocate_installed_substitutions(
    package_path: &Path,
    contract: &Contract,
    instance_id: &str,
    physical_prefix: &str,
    install_root: &Path,
) -> Result<()> {
    let package = contract
        .packages
        .iter()
        .find(|package| package.instance_id == instance_id)
        .ok_or_else(|| XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("契约缺少实例: {}", instance_id)))?;
    let substituted: Vec<&crate::contract::Entry> = contract
        .entries
        .iter()
        .filter(|entry| entry.instance_id == instance_id && entry.kind == "file" && entry.substitute)
        .collect();
    if substituted.is_empty() {
        return Ok(());
    }
    let logical_pairs = crate::contract::substitution_pairs(instance_id, &package.logical_prefix)?;
    let physical_pairs = crate::contract::substitution_pairs(instance_id, physical_prefix)?;
    let file = std::fs::File::open(package_path)
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    crate::xpkg::check_container_comment(archive.comment(), crate::xpkg::Container::Zxp, package_path)?;
    for entry in substituted {
        let source = entry.source.as_ref().ok_or_else(|| {
            XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("契约文件条目缺少来源: {}", entry.path))
        })?;
        let mut member = archive.by_name(&source.member).map_err(|_| {
            XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("包内缺少 {}", source.member))
        })?;
        let mut raw = Vec::new();
        std::io::Read::read_to_end(&mut member, &mut raw)
            .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
        let logical = crate::contract::substitute_bytes(&raw, &logical_pairs).0;
        if entry.sha256_final.as_deref() != Some(crate::xpkg::sha256_bytes(&logical).as_str()) {
            return Err(XpkgError::new_categorized(
                "E_DEB_FAILED",
                "deb",
                format!("DEB 逻辑内容摘要与 Contract 不一致: {}", entry.path),
            ));
        }
        let target = crate::profile::physical_path(install_root, &package.logical_prefix, &entry.path)?;
        if !target.is_file() {
            return Err(XpkgError::new_categorized(
                "E_DEB_FAILED",
                "deb",
                format!("dpkg 安装后缺少待重定位文件: {}", target.display()),
            ));
        }
        let current = crate::xpkg::sha256_file(&target)?;
        if Some(current.as_str()) != entry.sha256_final.as_deref() {
            continue;
        }
        let physical = crate::contract::substitute_bytes(&raw, &physical_pairs).0;
        crate::atomic_fs::write_bytes_atomic(
            install_root,
            &target,
            &physical,
            entry.mode,
            entry.uid,
            entry.gid,
            None,
        )?;
        apply_contract_metadata(&target, entry.mode, entry.uid, entry.gid, Some(entry.mtime))?;
    }
    Ok(())
}

/// 回滚/恢复重装统一 DEB（逻辑前缀内容）后，按旧账本期望摘要将需要替换的文件
/// 从内容寻址包归档重建为物理前缀内容；摘要已吻合的文件保持不变。
pub fn restore_physical_substitutions_from_package(
    package_path: &Path,
    instance_id: &str,
    install_root: &Path,
    logical_prefix: &str,
    files: &serde_json::Map<String, Value>,
) -> Result<()> {
    if files.is_empty() {
        return Ok(());
    }
    let physical_prefix = crate::profile::physical_prefix(install_root, logical_prefix)?
        .to_string_lossy()
        .to_string();
    let physical_pairs = crate::contract::substitution_pairs(instance_id, &physical_prefix)?;
    let mut raw_by_logical: Option<BTreeMap<String, String>> = None;
    for (relative, entry) in files {
        let expected = entry["sha256"].as_str().ok_or_else(|| {
            XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("恢复账本文件缺少摘要: {}", relative))
        })?;
        let target = crate::profile::physical_path(install_root, logical_prefix, relative)?;
        let metadata = match std::fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => metadata,
            Ok(_) => {
                return Err(XpkgError::new_categorized(
                    "E_DEB_FAILED",
                    "deb",
                    format!("恢复重装后目标不是普通文件: {}", target.display()),
                ))
            }
            Err(error) => {
                return Err(XpkgError::io_categorized(
                    "E_DEB_FAILED",
                    "deb",
                    &error,
                    format!("恢复重装后缺少文件 {}: {}", target.display(), error),
                ))
            }
        };
        let actual = crate::xpkg::sha256_file(&target)?;
        if actual != expected {
            if raw_by_logical.is_none() {
                let parsed: Value = read_hashes_strict(package_path)?;
                crate::xpkg::validate_payload_hashes(&parsed)?;
                let mut map = BTreeMap::new();
                for raw in parsed["files"].as_object().into_iter().flatten().map(|(key, _)| key) {
                    let logical = crate::xpkg::instance_payload_path(instance_id, raw)?;
                    map.insert(logical, raw.clone());
                }
                raw_by_logical = Some(map);
            }
            let raw = raw_by_logical
                .as_ref()
                .and_then(|map| map.get(relative))
                .ok_or_else(|| {
                    XpkgError::new_categorized(
                        "E_DEB_FAILED",
                        "deb",
                        format!("包归档缺少待恢复文件来源: {}", relative),
                    )
                })?;
            let member_name = format!("payload/{}", raw);
            let raw_bytes = crate::xpkg::read_archive_member(
                package_path,
                &member_name,
                crate::xpkg::MAX_ARCHIVE_MEMBER_SIZE,
            )?;
            let (physical, _) = crate::contract::substitute_bytes(&raw_bytes, &physical_pairs);
            let candidate = if crate::xpkg::sha256_bytes(&physical) == expected {
                Some(physical)
            } else if crate::xpkg::sha256_bytes(&raw_bytes) == expected {
                Some(raw_bytes)
            } else {
                None
            };
            let bytes = candidate.ok_or_else(|| {
                XpkgError::new_categorized(
                    "E_DEB_FAILED",
                    "deb",
                    format!(
                        "恢复重装后无法重建物理内容摘要: {} 期望 {}",
                        relative, expected
                    ),
                )
            })?;
            let mode = entry["mode"].as_u64().unwrap_or(0o644) as u32;
            let uid = entry["uid"].as_u64().unwrap_or_else(|| metadata.uid() as u64) as u32;
            let gid = entry["gid"].as_u64().unwrap_or_else(|| metadata.gid() as u64) as u32;
            crate::atomic_fs::write_bytes_atomic(
                install_root,
                &target,
                &bytes,
                mode,
                uid,
                gid,
                None,
            )?;
            if let Some(mtime) = entry["mtime"].as_i64() {
                apply_contract_metadata(&target, mode, uid, gid, Some(mtime))?;
            }
        }
    }
    Ok(())
}

fn root_args(root: &Path) -> Option<Vec<String>> {
    if root == Path::new("/") {
        std::env::var("XPN_DPKG_ADMINDIR")
            .ok()
            .filter(|path| !path.is_empty())
            .map(|path| vec![format!("--admindir={}", path)])
    } else {
        Some(vec![
            format!("--root={}", root.display()),
            format!("--admindir={}/.xpn/dpkg", root.display()),
        ])
    }
}

pub fn install_deb_file(deb_file: &Path, root: &Path) -> Result<()> {
    let mut cmd = dpkg_command("dpkg");
    if let Some(args) = root_args(root) {
        // 副本:apt 类系统依赖在副本账本中不可见,由 xpn 预检兜底(--force-depends)
        cmd.args(args).arg("--force-depends");
    }
    let out = cmd
        .arg("-i")
        .arg("--force-confnew")
        .arg("--force-confmiss")
        .arg(deb_file)
        .output()
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    if !out.status.success() {
        return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "dpkg 安装失败: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    Ok(())
}

/// `dpkg-deb -c` 的文件路径（排除目录），映射到实际安装根。
pub fn list_deb_archive_paths(deb: &Path, root: &Path) -> Result<Vec<PathBuf>> {
    let out = dpkg_command("dpkg-deb")
        .arg("-c")
        .arg(deb)
        .output()
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    if !out.status.success() {
        return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "dpkg-deb -c 失败: {}",
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let mut paths = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if line.trim_start().starts_with('d') {
            continue;
        }
        // `dpkg-deb -c` 每行 5 个固定字段后为完整路径；路径可含空格。
        let mut rest = line;
        let mut ok = true;
        for _ in 0..5 {
            rest = rest.trim_start();
            match rest.find(char::is_whitespace) {
                Some(index) => rest = &rest[index..],
                None => { ok = false; break; }
            }
        }
        if !ok {
            continue;
        }
        let raw_path = rest.trim();
        if raw_path.is_empty() {
            continue;
        }
        // 符号链接行形如 `./link -> target`，硬链接行含 ` link to `；
        // 仅取归档成员路径本身，不把链接目标拼进路径。
        let member_path = raw_path
            .split_once(" -> ")
            .map(|(path, _)| path)
            .unwrap_or(raw_path);
        let member_path = member_path
            .split_once(" link to ")
            .map(|(path, _)| path)
            .unwrap_or(member_path)
            .trim_end();
        let logical = member_path.trim_start_matches('.').trim_start_matches('/');
        if logical.is_empty() {
            continue;
        }
        let actual = if root == Path::new("/") {
            PathBuf::from("/").join(logical)
        } else {
            root.join(logical)
        };
        paths.push(actual);
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// `dpkg-query -L` 的完整路径列表（包含缺失对象），用于本地完整性检查。
pub fn list_deb_paths(name: &str, root: &Path) -> Result<Vec<PathBuf>> {
    let mut cmd = dpkg_command("dpkg-query");
    if let Some(args) = root_args(root) {
        cmd.args(args);
    }
    let out = cmd
        .args(["-L", name])
        .output()
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    if !out.status.success() {
        return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "dpkg-query 查询文件失败 {}: {}",
            name,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let mut paths = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let actual = if root == Path::new("/") {
            PathBuf::from(line)
        } else {
            root.join(line.trim_start_matches('/'))
        };
        paths.push(actual);
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

pub fn list_deb_files(name: &str, root: &Path) -> Result<Vec<PathBuf>> {
    let mut cmd = dpkg_command("dpkg-query");
    if let Some(args) = root_args(root) {
        cmd.args(args);
    }
    let out = cmd
        .args(["-L", name])
        .output()
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    if !out.status.success() {
        return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "dpkg-query 查询文件失败 {}: {}",
            name,
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let mut files = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let logical = Path::new(line.trim());
        let actual = if root == Path::new("/") {
            logical.to_path_buf()
        } else {
            root.join(line.trim().trim_start_matches('/'))
        };
        if actual.is_file() || actual.is_symlink() {
            files.push(actual);
        }
    }
    Ok(files)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebStatus {
    pub status: String,
    pub version: String,
}

impl DebStatus {
    /// `dpkg-query` 的 `${Status}` 三字段中首字段为 `install` 表示已安装/半安装态。
    pub fn is_installed(&self) -> bool {
        self.status.split_whitespace().next() == Some("install")
    }

    pub fn is_config_only(&self) -> bool {
        self.status.contains("config-files")
    }
}

/// O0-04：用 `dpkg-query` 显式查询包状态/版本；不存在返回 None，其他查询失败显式报错。
pub fn query_deb_status(name: &str, root: &Path) -> Result<Option<DebStatus>> {
    let mut cmd = dpkg_command("dpkg-query");
    if let Some(args) = root_args(root) {
        cmd.args(args);
    }
    let out = cmd
        .args(["-W", "-f=${Status}\t${Version}\n", name])
        .output()
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if out.status.code() == Some(1)
            && stdout.is_empty()
            && stderr.contains("no packages found")
        {
            return Ok(None);
        }
        return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "dpkg-query 查询状态失败 {}: {}",
            name,
            if stderr.is_empty() { stdout } else { stderr }
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text
        .lines()
        .find(|line| !line.trim().is_empty())
        .ok_or_else(|| XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("dpkg-query 未返回状态: {}", name)))?;
    let (status, version) = line.split_once('\t').ok_or_else(|| {
        XpkgError::new_categorized("E_DEB_FAILED", "deb", format!("dpkg-query 输出格式非法: {}", line))
    })?;
    let status = status.trim().to_string();
    let version = version.trim().to_string();
    if status.is_empty() || status.contains("not-installed") {
        return Ok(None);
    }
    Ok(Some(DebStatus { status, version }))
}

/// 读取归档 .deb 的 Version 字段（恢复旧 deb 后与 dpkg 实态比对）。
pub fn deb_archive_version(deb: &Path) -> Result<String> {
    let out = dpkg_command("dpkg-deb")
        .arg("-f")
        .arg(deb)
        .arg("Version")
        .output()
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    if !out.status.success() {
        return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "dpkg-deb 读取 Version 失败 {}: {}",
            deb.display(),
            String::from_utf8_lossy(&out.stderr)
        ));
    }
    let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if version.is_empty() {
        return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "dpkg-deb 未返回 Version: {}",
            deb.display()
        ));
    }
    Ok(version)
}

pub fn remove_deb(name: &str, force: bool, root: &Path, purge: bool) -> Result<()> {
    let current = query_deb_status(name, root)?;
    match &current {
        None => {
            crate::info!(
                "  警告:dpkg 账本中没有 {}(可能上次安装中断),仅清理 xpn 记账",
                name
            );
            return Ok(());
        }
        Some(status) if !status.is_installed() && !purge => {
            return Ok(());
        }
        _ => {}
    }
    let mut cmd = dpkg_command("dpkg");
    if let Some(args) = root_args(root) {
        cmd.args(args);
    }
    cmd.arg(if purge { "--purge" } else { "-r" });
    if force {
        cmd.arg("--force-depends");
    }
    let out = cmd
        .arg(name)
        .output()
        .map_err(|e| XpkgError::from_io_error("E_DEB_FAILED", "deb", &e))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let detail: Vec<&str> = stderr
            .lines()
            .filter(|l| l.contains("depends on") || l.contains("dependency problems"))
            .collect();
        let hint = if detail.is_empty() {
            String::new()
        } else {
            format!("\n反向依赖:\n{}", detail.join("\n"))
        };
        return crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "无法卸载 {}:dpkg 拒绝(可能有其他包依赖它){}\n提示:先卸载依赖它的包(如 meta),或按依赖逆序卸载",
            name, hint
        ));
    }
    match query_deb_status(name, root)? {
        None => Ok(()),
        Some(status) if status.is_config_only() && !purge => Ok(()),
        Some(status) if !status.is_installed() => Ok(()),
        Some(status) => crate::xpkg::err_categorized("E_DEB_FAILED", "deb", format!(
            "dpkg 卸载/清理后状态仍异常 {}: {} ({})",
            name, status.status, status.version
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deb_materialization_rejects_duplicate_hashes_json() {
        use std::io::Write;
        let temp = tempfile::tempdir().unwrap();
        let pkg = temp.path().join("duplicate-hashes.zxp");
        let file = std::fs::File::create(&pkg).unwrap();
        let mut zip = zip::ZipWriter::new(file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        zip.start_file(".xpn/hashes.json", options).unwrap();
        zip.write_all(
            br#"{"algorithm":"sha256","files":{"share/app":"0000000000000000000000000000000000000000000000000000000000000000","share/app":"0000000000000000000000000000000000000000000000000000000000000000"},"links":{}}"#,
        )
        .unwrap();
        zip.set_comment(crate::xpkg::CONTAINER_ZXP).unwrap();
        zip.finish().unwrap();
        let error = read_hashes_strict(&pkg).unwrap_err();
        assert!(error.to_string().contains("重复 JSON 字段"), "{error}");
    }

    fn test_contract(
        logical_prefix: &str,
        directories: Vec<crate::contract::Directory>,
    ) -> Contract {
        Contract {
            spec: "xpn/4".to_string(),
            kind: "contract".to_string(),
            deployment_id: "test-deploy".to_string(),
            tool_version: "4.0.0".to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            profile: crate::contract::ProfileRef {
                name: "test".to_string(),
                sha256: "p".repeat(64),
            },
            lock: crate::contract::LockRef {
                sha256: "l".repeat(64),
            },
            packages: vec![PackageSpec {
                instance_id: "package:demo#default".to_string(),
                name: "demo".to_string(),
                version: "0.1.0".to_string(),
                build_id: "default".to_string(),
                source_id: "src".to_string(),
                build_config_hash: "b".repeat(64),
                build_environment_sha256: None,
                file: "demo.zxp".to_string(),
                sha256: "c".repeat(64),
                arch: "amd64".to_string(),
                logical_prefix: logical_prefix.to_string(),
                pkg_type: "resource".to_string(),
                strategy: "deb".to_string(),
                dependencies: BTreeMap::new(),
                prerequisites: BTreeMap::new(),
                conffiles: vec![],
            }],
            entries: vec![],
            directories,
            hooks: vec![],
            hook_order: "per_instance".to_string(),
            conffiles: vec![],
            digest: "sha256:".to_string(),
        }
    }

    fn test_meta() -> DebControlMetadata {
        DebControlMetadata {
            name: "demo".to_string(),
            version: "0.1.0".to_string(),
            arch: "amd64".to_string(),
            codename: "dev".to_string(),
            maintainer: "t <t@example.com>".to_string(),
            description: "demo".to_string(),
            pkg_type: "resource".to_string(),
        }
    }

    #[test]
    fn build_deb_spec_injects_prefix_root_and_ancestor_directories() {
        let contract = test_contract(
            "/opt/demo",
            vec![
                crate::contract::Directory {
                    instance_id: "package:demo#default".to_string(),
                    path: String::new(),
                    mode: 0o750,
                    uid: 1002,
                    gid: 1003,
                },
                crate::contract::Directory {
                    instance_id: "package:demo#default".to_string(),
                    path: "share".to_string(),
                    mode: 0o755,
                    uid: 1002,
                    gid: 1003,
                },
            ],
        );
        let entries = vec![crate::deb_builder::DebPayloadEntry {
            path: "opt/demo/share/a.txt".to_string(),
            kind: "file".to_string(),
            mode: 0o644,
            uid: 1002,
            gid: 1003,
            target: None,
            data: Some(b"a\n".to_vec()),
        }];
        let spec = build_deb_spec(
            &contract,
            "package:demo#default",
            &test_meta(),
            &BTreeSet::new(),
            entries,
        )
        .unwrap();
        let by_path: BTreeMap<String, (String, u32, u32, u32)> = spec
            .entries
            .iter()
            .map(|item| {
                (
                    item.path.clone(),
                    (item.kind.clone(), item.mode, item.uid, item.gid),
                )
            })
            .collect();
        assert_eq!(by_path.get("opt"), Some(&("dir".to_string(), 0o755, 0, 0)));
        assert_eq!(
            by_path.get("opt/demo"),
            Some(&("dir".to_string(), 0o750, 1002, 1003))
        );
        assert_eq!(
            by_path.get("opt/demo/share"),
            Some(&("dir".to_string(), 0o755, 1002, 1003))
        );
        assert_eq!(
            by_path
                .get("opt/demo/share/a.txt")
                .map(|item| item.0.as_str()),
            Some("file")
        );
        assert_eq!(spec.entries.len(), 4);
    }

    #[test]
    fn build_deb_spec_root_prefix_does_not_inject_opt_or_empty_root() {
        let contract = test_contract(
            "/",
            vec![crate::contract::Directory {
                instance_id: "package:demo#default".to_string(),
                path: "share".to_string(),
                mode: 0o750,
                uid: 1002,
                gid: 1003,
            }],
        );
        let entries = vec![crate::deb_builder::DebPayloadEntry {
            path: "share/a.txt".to_string(),
            kind: "file".to_string(),
            mode: 0o644,
            uid: 1002,
            gid: 1003,
            target: None,
            data: Some(b"a\n".to_vec()),
        }];
        let spec = build_deb_spec(
            &contract,
            "package:demo#default",
            &test_meta(),
            &BTreeSet::new(),
            entries,
        )
        .unwrap();
        let paths: Vec<&str> = spec.entries.iter().map(|item| item.path.as_str()).collect();
        assert_eq!(paths.len(), 2);
        assert!(paths.contains(&"share"));
        assert!(paths.contains(&"share/a.txt"));
        assert!(!paths.contains(&"opt"));
        assert!(!paths.iter().any(|path| path.is_empty()));
        let share = spec
            .entries
            .iter()
            .find(|item| item.path == "share")
            .unwrap();
        assert_eq!((share.mode, share.uid, share.gid), (0o750, 1002, 1003));
    }
}
