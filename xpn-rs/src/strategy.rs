//! strategy：把 stage 树转换为 tar/deb artifacts + artifact-manifest。
//!
//! 只写 workspace，不安装、不接触目标状态。
//!
//! GAP-IMPL-10：stage-manifest、contract 与 stage 树必须逐项绑定并完整校验；
//! 校验后通过目录 fd（openat + O_NOFOLLOW）流式复制到私有快照，再从快照打包，
//! 避免校验与实际使用之间的替换竞态。

use crate::contract::Contract;
use crate::xpkg::{self, Result, XpkgError};
use serde_json::{json, Value};
use sha2::Digest;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub struct StrategyOutput {
    pub manifest_path: PathBuf,
    pub manifest: Value,
}

struct ValidatedItem {
    instance_id: String,
    path: String,
    physical: PathBuf,
    relative_to_tree: PathBuf,
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    sha256: String,
    size: u64,
    target: Option<String>,
}

fn sha256_pattern(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn require_string<'a>(value: &'a Value, field: &str) -> Result<&'a str> {
    value[field]
        .as_str()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("stage-manifest 字段 {} 必须是字符串", field)))
}

fn require_u64(value: &Value, field: &str) -> Result<u64> {
    value[field]
        .as_u64()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("stage-manifest 字段 {} 必须是非负整数", field)))
}

const MAX_OWNER: u64 = 4_294_967_294;

fn owner_invalid(field: &str, path: &str, value: &Value) -> XpkgError {
    xpkg::coded_err(
        "E_ARTIFACT_OWNER_INVALID",
        "artifact",
        Some(field),
        format!("owner 数值非法: {} {}={}", path, field, value),
    )
}

fn require_owner(item: &Value, field: &str, path: &str) -> Result<u32> {
    let value = &item[field];
    let Some(number) = value.as_u64() else {
        return Err(owner_invalid(field, path, value));
    };
    if number > MAX_OWNER {
        return Err(owner_invalid(field, path, value));
    }
    Ok(number as u32)
}

fn validate_owner_pair(uid: u32, gid: u32, path: &str) -> Result<()> {
    if uid as u64 > MAX_OWNER {
        return Err(xpkg::coded_err(
            "E_ARTIFACT_OWNER_INVALID",
            "artifact",
            Some("uid"),
            format!("owner 数值非法: {} uid={}", path, uid),
        ));
    }
    if gid as u64 > MAX_OWNER {
        return Err(xpkg::coded_err(
            "E_ARTIFACT_OWNER_INVALID",
            "artifact",
            Some("gid"),
            format!("owner 数值非法: {} gid={}", path, gid),
        ));
    }
    Ok(())
}

fn cstring(value: &std::ffi::OsStr, what: &str) -> Result<CString> {
    CString::new(value.as_bytes()).map_err(|_| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("{} 包含 NUL", what)))
}

/// 从 base 目录安全打开相对路径文件，路径每一段都使用 O_NOFOLLOW。
fn open_file_nofollow(base: &Path, relative: &Path) -> Result<File> {
    let base_c = cstring(base.as_os_str(), "stage tree")?;
    let base_fd = unsafe {
        libc::open(
            base_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if base_fd < 0 {
        return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
            "无法打开 stage 树目录 {}: {}",
            base.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: base_fd is a fresh owned descriptor.
    let mut current = unsafe { OwnedFd::from_raw_fd(base_fd) };
    let components: Vec<_> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_os_string()),
            _ => None,
        })
        .collect();
    if components.is_empty() {
        return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage 树路径为空".to_string()));
    }
    for (index, component) in components.iter().enumerate() {
        let c = cstring(component, "stage 路径")?;
        let last = index + 1 == components.len();
        let flags = if last {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        } else {
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
        };
        let fd = unsafe { libc::openat(current.as_raw_fd(), c.as_ptr(), flags) };
        if fd < 0 {
            return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "无法安全打开 stage 文件 {}: {}",
                base.join(relative).display(),
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: fd is a fresh owned descriptor.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        if last {
            return Ok(File::from(owned));
        }
        current = owned;
    }
    unreachable!()
}

fn read_link_nofollow(base: &Path, relative: &Path) -> Result<String> {
    let base_c = cstring(base.as_os_str(), "stage tree")?;
    let base_fd = unsafe {
        libc::open(
            base_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if base_fd < 0 {
        return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
            "无法打开 stage 树目录 {}: {}",
            base.display(),
            std::io::Error::last_os_error()
        )));
    }
    // SAFETY: base_fd is a fresh owned descriptor.
    let mut current = unsafe { OwnedFd::from_raw_fd(base_fd) };
    let components: Vec<_> = relative
        .components()
        .filter_map(|component| match component {
            Component::Normal(name) => Some(name.to_os_string()),
            _ => None,
        })
        .collect();
    if components.is_empty() {
        return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage 树链接路径为空".to_string()));
    }
    for (index, component) in components.iter().enumerate() {
        let c = cstring(component, "stage 路径")?;
        let last = index + 1 == components.len();
        if last {
            let mut buffer = vec![0u8; 4096];
            let length = unsafe {
                libc::readlinkat(
                    current.as_raw_fd(),
                    c.as_ptr(),
                    buffer.as_mut_ptr() as *mut libc::c_char,
                    buffer.len(),
                )
            };
            if length < 0 {
                return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "无法读取 stage 链接 {}: {}",
                    base.join(relative).display(),
                    std::io::Error::last_os_error()
                )));
            }
            buffer.truncate(length as usize);
            return String::from_utf8(buffer)
                .map_err(|_| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage 链接目标不是 UTF-8".to_string()));
        }
        let fd = unsafe {
            libc::openat(
                current.as_raw_fd(),
                c.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "无法安全进入 stage 链接父目录 {}: {}",
                base.join(relative).display(),
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: fd is a fresh owned descriptor.
        current = unsafe { OwnedFd::from_raw_fd(fd) };
    }
    unreachable!()
}

fn path_string(path: &Path) -> String {
    let mut text = String::new();
    for component in path.components() {
        if let Component::Normal(part) = component {
            if !text.is_empty() {
                text.push('/');
            }
            text.push_str(&part.to_string_lossy());
        }
    }
    text
}

fn validate_manifest_and_contract(
    manifest_path: &Path,
    manifest: &Value,
) -> Result<(PathBuf, PathBuf, Contract, String, Vec<ValidatedItem>, BTreeMap<String, PathBuf>)> {
    if manifest["spec"] != "xpn/4" || manifest["type"] != "stage-manifest" {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest 的 spec/type 必须为 xpn/4 stage-manifest".to_string());
    }
    let stored = require_string(manifest, "manifest_sha256")?;
    let actual = crate::stage::manifest_digest(manifest)?;
    if stored != actual {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest manifest_sha256 与内容不符".to_string());
    }
    let digest = require_string(manifest, "plan_digest")?;
    if !digest
        .strip_prefix("sha256:")
        .is_some_and(sha256_pattern)
    {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest plan_digest 必须为 sha256:<64hex>".to_string());
    }
    let state_sha = require_string(manifest, "state_sha256")?;
    if !sha256_pattern(state_sha) {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest state_sha256 非法".to_string());
    }
    let media = &manifest["media"];
    if !matches!(media["kind"].as_str(), Some("xpse" | "dir")) {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest media.kind 非法".to_string());
    }
    let media_sha = require_string(media, "sha256")?;
    if !sha256_pattern(media_sha) {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest media.sha256 非法".to_string());
    }
    let contract_digest = require_string(media, "contract_digest")?;
    if !contract_digest
        .strip_prefix("sha256:")
        .is_some_and(sha256_pattern)
    {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest media.contract_digest 非法".to_string());
    }
    let contract_sha256_expected = require_string(media, "contract_sha256")?;
    if !sha256_pattern(contract_sha256_expected) {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest media.contract_sha256 非法".to_string());
    }

    let stage_root = manifest_path
        .parent()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest 缺少父目录".to_string()))?;
    let stage_root = std::fs::canonicalize(stage_root)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("无法解析 stage 目录: {}", e)))?;
    let contract_path = stage_root.join("contract.json");
    let metadata = std::fs::symlink_metadata(&contract_path).map_err(|e| {
        xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("无法读取 {}: {}", contract_path.display(), e))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
            "contract.json 必须是普通文件且不得为符号链接: {}",
            contract_path.display()
        ));
    }
    let (contract_value, contract_bytes) =
        crate::json_io::read_strict_json_and_bytes_for(&contract_path, "E_STRATEGY_FAILED", "strategy")?;
    let contract_sha256 = xpkg::sha256_bytes(&contract_bytes);
    let mut contract: Contract = serde_json::from_value(contract_value)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("contract.json 非法: {}", e)))?;
    contract.validate()?;
    for directory in &contract.directories {
        let path = if directory.path.is_empty() {
            "/"
        } else {
            directory.path.as_str()
        };
        validate_owner_pair(directory.uid, directory.gid, path)?;
    }
    for entry in &contract.entries {
        validate_owner_pair(entry.uid, entry.gid, &entry.path)?;
    }
    let stored_digest = contract.digest.clone();
    contract.recompute_digest()?;
    if contract.digest != stored_digest {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
            "contract digest 与内容不符: {} != {}",
            stored_digest, contract.digest
        ));
    }
    if contract.digest != contract_digest {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
            "contract digest 与 stage-manifest 绑定不符: {} != {}",
            contract.digest, contract_digest
        ));
    }
    if contract_sha256 != contract_sha256_expected {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
            "contract 原始字节摘要与 stage-manifest 绑定不符: {} != {}",
            contract_sha256, contract_sha256_expected
        ));
    }
    let expected_build_environment = crate::stage::contract_build_environment(&contract)?;
    match (
        expected_build_environment.as_deref(),
        manifest.get("build_environment_sha256"),
    ) {
        (Some(expected), Some(Value::String(actual))) if actual == expected => {}
        (None, None) | (None, Some(Value::Null)) => {}
        _ => {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest build_environment_sha256 与 Contract 不一致（C-DEC-04/D15）: {:?}",
                manifest.get("build_environment_sha256")
            ));
        }
    }

    let tree_root = stage_root.join("tree");
    let tree_meta = std::fs::symlink_metadata(&tree_root)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("stage 树缺失 {}: {}", tree_root.display(), e)))?;
    if tree_meta.file_type().is_symlink() || !tree_meta.is_dir() {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
            "stage 树必须是真实目录且不得为符号链接: {}",
            tree_root.display()
        ));
    }
    let tree_root = std::fs::canonicalize(&tree_root)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("无法解析 stage 树: {}", e)))?;

    let packages: BTreeMap<String, &crate::contract::PackageSpec> = contract
        .packages
        .iter()
        .map(|package| (package.instance_id.clone(), package))
        .collect();
    let entries: BTreeMap<(String, String), &crate::contract::Entry> = contract
        .entries
        .iter()
        .map(|entry| ((entry.instance_id.clone(), entry.path.clone()), entry))
        .collect();

    let items_array = manifest["items"]
        .as_array()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest items 必须是数组".to_string()))?;
    if items_array.is_empty() {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest 没有可打包的条目".to_string());
    }
    let allowed_item_fields: [&str; 11] = [
        "instance_id",
        "path",
        "physical",
        "kind",
        "mode",
        "uid",
        "gid",
        "sha256",
        "size",
        "source",
        "target",
    ];
    let required_item_fields: [&str; 10] = [
        "instance_id",
        "path",
        "physical",
        "kind",
        "mode",
        "uid",
        "gid",
        "sha256",
        "size",
        "source",
    ];
    let mut items = Vec::new();
    let mut roots: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    let mut paths_by_instance: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for item in items_array {
        let object = item
            .as_object()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage-manifest item 必须是对象".to_string()))?;
        if let Some(field) = object
            .keys()
            .find(|field| !allowed_item_fields.contains(&field.as_str()))
        {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("stage-manifest item 包含未知字段 {}", field));
        }
        for field in required_item_fields {
            if !object.contains_key(field) {
                return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("stage-manifest item 缺少字段 {}", field));
            }
        }
        let instance_id = require_string(item, "instance_id")?.to_string();
        if !packages.contains_key(&instance_id) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest item 的实例不在 contract 中: {}",
                instance_id
            ));
        }
        let path = require_string(item, "path")?.to_string();
        xpkg::validate_relative_path(&path)?;
        let physical_text = require_string(item, "physical")?;
        if !physical_text.starts_with('/') {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest item physical 必须是绝对路径: {}",
                physical_text
            ));
        }
        let kind = require_string(item, "kind")?.to_string();
        if !["file", "link", "dir"].contains(&kind.as_str()) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("stage-manifest item kind 非法: {}", kind));
        }
        let mode = require_u64(item, "mode")?;
        if mode > 0o7777 {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("stage-manifest item 属性非法: {}", path));
        }
        let uid = require_owner(item, "uid", &path)?;
        let gid = require_owner(item, "gid", &path)?;
        let sha256 = require_string(item, "sha256")?.to_string();
        if !sha256_pattern(&sha256) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("stage-manifest item sha256 非法: {}", path));
        }
        let size = require_u64(item, "size")?;
        let source = item["source"].as_object().ok_or_else(|| {
            xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("stage-manifest item source 必须是对象: {}", path))
        })?;
        let source_package = source["package"]
            .as_str()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("item source.package 缺失: {}", path)))?;
        let source_member = source["member"]
            .as_str()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("item source.member 缺失: {}", path)))?;
        if !seen.insert((instance_id.clone(), path.clone())) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest item 重复: {}:{}",
                instance_id, path
            ));
        }
        let entry = entries
            .get(&(instance_id.clone(), path.clone()))
            .ok_or_else(|| {
                xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "stage-manifest item 不在 contract entries 中: {}:{}",
                    instance_id, path
                ))
            })?;
        if entry.kind != kind || entry.mode != mode as u32 || entry.uid != uid as u32 || entry.gid != gid as u32 {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest item 与 contract 条目身份/属性不一致: {}:{}",
                instance_id, path
            ));
        }
        let entry_source = entry.source.as_ref().ok_or_else(|| {
            xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("contract 条目缺少 source: {}:{}", instance_id, path))
        })?;
        if entry_source.package != source_package || entry_source.member != source_member {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest item source 与 contract 不一致: {}:{}",
                instance_id, path
            ));
        }
        if kind == "file" {
            if entry.sha256_final.as_deref() != Some(sha256.as_str())
                || entry.size_final != Some(size)
            {
                return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "stage-manifest item 摘要/大小与 contract 不一致: {}:{}",
                    instance_id, path
                ));
            }
        }
        let target = item.get("target").and_then(Value::as_str).map(str::to_string);
        if kind == "link" {
            match (&target, entry.target.as_deref()) {
                (Some(left), Some(right)) if left == right => {}
                _ => {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage-manifest link target 与 contract 不一致: {}:{}",
                        instance_id, path
                    ))
                }
            }
        }
        let suffix = format!("/{}", path.trim_start_matches('/'));
        let root_text = physical_text.strip_suffix(&suffix).ok_or_else(|| {
            xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest physical 与 path 不匹配: {}",
                physical_text
            ))
        })?;
        let root_path = PathBuf::from(root_text);
        let normalized_physical = crate::pathguard::normalize_absolute(Path::new(physical_text))?;
        let normalized_root = crate::pathguard::normalize_absolute(&root_path)?;
        if normalized_physical != normalized_root.join(&path) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest physical 不是实例根下的声明路径: {}",
                physical_text
            ));
        }
        if let Some(existing_root) = roots.get(&instance_id) {
            if existing_root != &normalized_root {
                return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "stage-manifest 同一实例指向多个 stage 根: {}",
                    instance_id
                ));
            }
        } else {
            roots.insert(instance_id.clone(), normalized_root.clone());
        }
        paths_by_instance
            .entry(instance_id.clone())
            .or_default()
            .insert(path.clone());
        items.push(ValidatedItem {
            instance_id,
            path,
            physical: normalized_physical,
            relative_to_tree: PathBuf::new(),
            kind,
            mode: mode as u32,
            uid: uid as u32,
            gid: gid as u32,
            sha256,
            size,
            target,
        });
    }

    // 反向覆盖：contract 的每个条目都必须被 stage-manifest 精确覆盖，禁止遗漏
    // 单个条目或整个包后通过重算 manifest_sha256 绕过。
    for entry in &contract.entries {
        if !seen.contains(&(entry.instance_id.clone(), entry.path.clone())) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage-manifest 遗漏 contract 条目: {}:{}",
                entry.instance_id, entry.path
            ));
        }
    }

    // 每个实例根必须直接位于 stage tree 下；拒绝路径逃逸/符号链接根。
    for (instance_id, root) in &roots {
        let meta = std::fs::symlink_metadata(root).map_err(|e| {
            xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage 实例根不可访问 {}: {}",
                root.display(),
                e
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage 实例根必须是真实目录且不得为符号链接: {}",
                root.display()
            ));
        }
        let canonical = std::fs::canonicalize(root)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("无法解析 stage 实例根 {}: {}", root.display(), e)))?;
        if canonical.parent() != Some(tree_root.as_path()) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "stage 实例根不在 stage 树内: {}",
                root.display()
            ));
        }
        if paths_by_instance
            .get(instance_id)
            .map(|paths| paths.is_empty())
            .unwrap_or(true)
        {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("stage 实例没有条目: {}", instance_id));
        }
    }

    // 校验实际 stage 树：每个非目录对象必须被 manifest item 精确描述；额外文件/
    // 链接、缺失对象、类型不符、父祖先符号链接全部拒绝。
    let mut items_by_path: BTreeMap<(String, String), &ValidatedItem> = BTreeMap::new();
    for item in &items {
        items_by_path.insert((item.instance_id.clone(), item.path.clone()), item);
    }
    for (instance_id, root) in &roots {
        let declared = paths_by_instance
            .get(instance_id)
            .cloned()
            .unwrap_or_default();
        let mut ancestor_dirs: BTreeSet<String> = BTreeSet::new();
        for path in &declared {
            let parts: Vec<&str> = path.split('/').collect();
            for stop in 1..parts.len() {
                ancestor_dirs.insert(parts[..stop].join("/"));
            }
        }
        let mut observed_files: BTreeSet<String> = BTreeSet::new();
        for entry in walkdir::WalkDir::new(root)
            .follow_links(false)
            .into_iter()
        {
            let entry = entry.map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
            if entry.path() == root {
                continue;
            }
            let relative = entry
                .path()
                .strip_prefix(root)
                .map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
            let relative = path_string(relative);
            let file_type = entry.file_type();
            if file_type.is_symlink() {
                let item = items_by_path
                    .get(&(instance_id.clone(), relative.clone()))
                    .ok_or_else(|| {
                        xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                            "stage 树包含未声明符号链接: {}:{}",
                            instance_id, relative
                        ))
                    })?;
                if item.kind != "link" {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树对象类型与 manifest 不符: {}:{}",
                        instance_id, relative
                    ));
                }
                observed_files.insert(relative);
            } else if file_type.is_file() {
                let item = items_by_path
                    .get(&(instance_id.clone(), relative.clone()))
                    .ok_or_else(|| {
                        xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                            "stage 树包含未声明文件: {}:{}",
                            instance_id, relative
                        ))
                    })?;
                if item.kind != "file" {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树对象类型与 manifest 不符: {}:{}",
                        instance_id, relative
                    ));
                }
                observed_files.insert(relative);
            } else if file_type.is_dir() {
                let declared_dir = items_by_path
                    .get(&(instance_id.clone(), relative.clone()))
                    .is_some_and(|item| item.kind == "dir");
                if !declared_dir && !ancestor_dirs.contains(&relative) {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树包含未声明目录: {}:{}",
                        instance_id, relative
                    ));
                }
            } else {
                return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "stage 树包含不支持的对象类型: {}:{}",
                    instance_id, relative
                ));
            }
        }
        for (item_instance, item_path) in items_by_path.keys() {
            if item_instance == instance_id && !observed_files.contains(item_path) {
                let item = items_by_path
                    .get(&(item_instance.clone(), item_path.clone()))
                    .unwrap();
                if item.kind != "dir" {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树缺少 manifest 声明的对象: {}:{}",
                        item_instance, item_path
                    ));
                }
            }
        }
    }

    for item in &mut items {
        let root = roots
            .get(&item.instance_id)
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage 实例根缺失".to_string()))?;
        let relative = item
            .physical
            .strip_prefix(&tree_root)
            .map_err(|_| {
                xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "stage item 物理路径不在 stage 树内: {}",
                    item.physical.display()
                ))
            })?
            .to_path_buf();
        let _ = root;
        item.relative_to_tree = relative;
    }

    Ok((
        stage_root,
        tree_root,
        contract,
        contract_sha256,
        items,
        roots,
    ))
}

fn snapshot_items(
    tree_root: &Path,
    items: &[ValidatedItem],
    roots: &BTreeMap<String, PathBuf>,
) -> Result<(tempfile::TempDir, BTreeMap<String, PathBuf>)> {
    let snapshot = tempfile::tempdir().map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
    let snapshot_tree = snapshot.path().join("tree");
    std::fs::create_dir_all(&snapshot_tree).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
    let mut snapshot_roots = BTreeMap::new();
    let mut used_names = BTreeSet::new();
    for (instance_id, root) in roots {
        let name = root
            .file_name()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage 实例根缺少名称".to_string()))?
            .to_string_lossy()
            .to_string();
        if !used_names.insert(name.clone()) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("stage 实例根名称重复: {}", name));
        }
        let target_root = snapshot_tree.join(&name);
        std::fs::create_dir_all(&target_root).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
        snapshot_roots.insert(instance_id.clone(), target_root);
    }
    for item in items {
        let snapshot_root = snapshot_roots
            .get(&item.instance_id)
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage 实例根缺失".to_string()))?;
        let target = snapshot_root.join(&item.path);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
        }
        match item.kind.as_str() {
            "file" => {
                let mut source = open_file_nofollow(tree_root, &item.relative_to_tree)?;
                let metadata = source
                    .metadata()
                    .map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
                if !metadata.file_type().is_file() {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树目标不是普通文件: {}",
                        item.physical.display()
                    ));
                }
                if metadata.len() != item.size {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树文件大小不符: {} 期望 {} 实际 {}",
                        item.path,
                        item.size,
                        metadata.len()
                    ));
                }
                let mut output = File::create(&target).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
                let mut hasher = sha2::Sha256::new();
                let mut buffer = [0u8; 1024 * 1024];
                let mut total = 0u64;
                loop {
                    let count = source
                        .read(&mut buffer)
                        .map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
                    if count == 0 {
                        break;
                    }
                    total = total
                        .checked_add(count as u64)
                        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage 文件大小溢出".to_string()))?;
                    if total > item.size {
                        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                            "stage 树文件大小不符: {} 期望 {} 实际超过",
                            item.path, item.size
                        ));
                    }
                    hasher.update(&buffer[..count]);
                    output
                        .write_all(&buffer[..count])
                        .map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
                }
                if total != item.size {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树文件大小不符: {} 期望 {} 实际 {}",
                        item.path, item.size, total
                    ));
                }
                let actual = format!("{:x}", hasher.finalize());
                if actual != item.sha256 {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树文件摘要不符: {} 期望 {} 实际 {}",
                        item.path, item.sha256, actual
                    ));
                }
                // O5-02：私有快照文件仅本进程读取并打包，不在快照阶段逐文件 sync；
                // 公开 artifact/manifest 发布边界继续保留 sync/原子发布。
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(item.mode))
                    .map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
            }
            "link" => {
                let target_text = read_link_nofollow(tree_root, &item.relative_to_tree)?;
                let expected = item
                    .target
                    .as_deref()
                    .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "link item 缺少 target".to_string()))?;
                if target_text != expected {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 树链接目标不符: {} 期望 {} 实际 {}",
                        item.path, expected, target_text
                    ));
                }
                let _ = std::fs::remove_file(&target);
                symlink(&target_text, &target).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
            }
            "dir" => {
                std::fs::create_dir_all(&target).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(item.mode))
                    .map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
            }
            other => return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("未知 stage item kind: {}", other)),
        }
    }
    Ok((snapshot, snapshot_roots))
}

pub fn run_strategy(manifest_path: &Path, out: &Path, strategy: &str) -> Result<StrategyOutput> {
    if !["tar", "deb"].contains(&strategy) {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("未知 strategy: {}", strategy));
    }
    let manifest: Value =
        crate::json_io::read_strict_json_for(manifest_path, "E_STRATEGY_FAILED", "strategy")?;
    let (stage_root, tree_root, contract, contract_sha256, items, roots) =
        validate_manifest_and_contract(manifest_path, &manifest)?;
    let (deb_metadata, deb_probe_names) = if strategy == "deb" {
        let (metadata, probe_names) = load_stage_packages(&stage_root, &contract)?;
        (Some(metadata), Some(probe_names))
    } else {
        (None, None)
    };
    let (_snapshot, snapshot_roots) = snapshot_items(&tree_root, &items, &roots)?;
    let plan_digest = require_string(&manifest, "plan_digest")?.to_string();
    let build_environment_sha256 = crate::stage::contract_build_environment(&contract)?;

    std::fs::create_dir_all(out).map_err(|e| {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            xpkg::coded_err(
                "E_PERMISSION_DENIED",
                "permission",
                Some("out"),
                format!("无法创建 strategy 输出目录 {}: {}", out.display(), e),
            )
        } else {
            xpkg::coded_err(
                "E_OUTPUT_WRITE_FAILED",
                "graph",
                Some("out"),
                format!("无法创建 strategy 输出目录 {}: {}", out.display(), e),
            )
        }
    })?;
    let out = std::fs::canonicalize(out).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
    // OPT-S-002 / D13：先私有临时目录生成并读回验证，预检目标后成对发布。
    let staging = tempfile::Builder::new()
        .prefix(".xpn-strategy-")
        .tempdir_in(&out)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::PermissionDenied {
                xpkg::coded_err(
                    "E_PERMISSION_DENIED",
                    "permission",
                    Some("out"),
                    format!("无法创建 strategy 临时目录: {}", error),
                )
            } else {
                xpkg::coded_err(
                    "E_OUTPUT_WRITE_FAILED",
                    "graph",
                    Some("out"),
                    format!("无法创建 strategy 临时目录: {}", error),
                )
            }
        })?;
    let artifacts_dir = out.join("artifacts");
    match std::fs::symlink_metadata(&artifacts_dir) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_dir() => {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "artifacts 输出目标不是真实目录（拒绝 symlink/非目录）: {}",
                artifacts_dir.display()
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "无法检查 artifacts 输出目录 {}: {}",
                artifacts_dir.display(),
                error
            )));
        }
    }

    struct StagedArtifact {
        instance_id: String,
        package_name: String,
        temp_artifact: PathBuf,
        final_path: PathBuf,
        sha256: String,
        size: u64,
        entries: Vec<ArtifactEntry>,
    }
    let mut staged_results: Vec<StagedArtifact> = Vec::new();
    for (instance_id, snapshot_root) in &snapshot_roots {
        let package_name = package_name(instance_id);
        let wrapper_name = snapshot_root
            .file_name()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "stage 实例目录缺少名称".to_string()))?
            .to_string_lossy()
            .to_string();
        let payload = payload_for_instance(&contract, instance_id, &items, snapshot_root)?;
        let file_name = match strategy {
            "tar" => format!("{}.tar.gz", file_stem(&package_name, instance_id)),
            "deb" => {
                let version = contract
                    .packages
                    .iter()
                    .find(|package| package.instance_id == *instance_id)
                    .map(|package| package.version.as_str())
                    .unwrap_or("0.0.0");
                let arch = match std::env::consts::ARCH {
                    "x86_64" => "amd64",
                    "aarch64" => "arm64",
                    other => other,
                };
                format!("{}_{}_{}.deb", package_name, version, arch)
            }
            _ => unreachable!(),
        };
        let temp_artifact = staging.path().join(&file_name);
        let entries = match strategy {
            "tar" => build_tar_artifact(&temp_artifact, &wrapper_name, &payload, staging.path())?,
            "deb" => build_deb_artifact(
                &temp_artifact,
                &contract,
                instance_id,
                deb_metadata
                    .as_ref()
                    .and_then(|metadata| metadata.get(instance_id))
                    .ok_or_else(|| {
                        xpkg::XpkgError::new_categorized(
                            "E_STRATEGY_FAILED",
                            "strategy",
                            format!("stage packages.json 缺少实例: {}", instance_id),
                        )
                    })?,
                deb_probe_names.as_ref().expect("deb probe names"),
                &payload,
                staging.path(),
            )?,
            _ => unreachable!(),
        };
        let temp_meta = std::fs::symlink_metadata(&temp_artifact).map_err(|e| {
            xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("无法读取临时产物 {}: {}", temp_artifact.display(), e))
        })?;
        if temp_meta.file_type().is_symlink() || !temp_meta.is_file() {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("临时产物不是普通文件: {}", temp_artifact.display()));
        }
        let sha256 = xpkg::sha256_file(&temp_artifact)?;
        let size = temp_meta.len();
        let final_path = artifacts_dir.join(&file_name);
        staged_results.push(StagedArtifact {
            instance_id: instance_id.clone(),
            package_name: package_name.clone(),
            temp_artifact,
            final_path,
            sha256,
            size,
            entries,
        });
    }
    let manifest_path = out.join("artifact-manifest.json");
    for staged in &staged_results {
        match std::fs::symlink_metadata(&staged.final_path) {
            Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
                return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "产物目标不是普通文件（拒绝 symlink/目录/特殊文件）: {}",
                    staged.final_path.display()
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "无法检查产物目标 {}: {}",
                    staged.final_path.display(),
                    error
                )));
            }
        }
    }
    match std::fs::symlink_metadata(&manifest_path) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.is_file() => {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "产物目标不是普通文件（拒绝 symlink/目录/特殊文件）: {}",
                manifest_path.display()
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "无法检查产物目标 {}: {}",
                manifest_path.display(),
                error
            )));
        }
    }

    let actual = crate::stage::manifest_digest(&manifest)?;
    let mut items_json = Vec::new();
    for staged in &staged_results {
        items_json.push(json!({
            "instance_id": staged.instance_id,
            "package_name": staged.package_name,
            "strategy": strategy,
            "artifact": staged.final_path.to_string_lossy(),
            "sha256": staged.sha256,
            "size": staged.size,
            "entries": staged.entries.iter().map(ArtifactEntry::to_json).collect::<Vec<_>>(),
        }));
    }
    let mut artifact_manifest = json!({
        "spec": "xpn/4",
        "type": "artifact-manifest",
        "plan_digest": plan_digest,
        "build_environment_sha256": build_environment_sha256,
        "stage_manifest_sha256": actual,
        "contract": {
            "sha256": contract_sha256,
            "digest": contract.digest,
        },
        "created_at": xpkg::now_utc_iso()?,
        "items": items_json,
        "manifest_sha256": "",
    });
    let digest = crate::stage::manifest_digest(&artifact_manifest)?;
    artifact_manifest["manifest_sha256"] = json!(digest);
    let staged_manifest = staging.path().join("artifact-manifest.json");
    crate::action::write_json_atomic(&staged_manifest, &artifact_manifest)?;

    let mut publish_files: Vec<(PathBuf, PathBuf)> = staged_results
        .iter()
        .map(|staged| (staged.temp_artifact.clone(), staged.final_path.clone()))
        .collect();
    publish_files.push((staged_manifest, manifest_path.clone()));
    let publication = match crate::action::publish_guard(&out, &publish_files) {
        Ok(publication) => publication,
        Err(error) => {
            let _ = std::fs::remove_dir(out.join(".xpn-publications"));
            return Err(error);
        }
    };
    publication.commit()?;
    let _ = std::fs::remove_dir(out.join(".xpn-publications"));
    crate::atomic_fs::fsync_dir(&out)?;
    Ok(StrategyOutput {
        manifest_path,
        manifest: artifact_manifest,
    })
}

fn normalize_archive_path(path: &str) -> String {
    let mut value = path.trim();
    while let Some(rest) = value.strip_prefix("./") {
        value = rest;
    }
    value.trim_matches('/').to_string()
}

struct PayloadEntry {
    path: String,
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    #[allow(dead_code)]
    size: u64,
    #[allow(dead_code)]
    sha256: Option<String>,
    target: Option<String>,
    data: Option<Vec<u8>>,
}

fn payload_for_instance(
    contract: &Contract,
    instance_id: &str,
    items: &[ValidatedItem],
    snapshot_root: &Path,
) -> Result<Vec<PayloadEntry>> {
    let mut dirs: BTreeMap<String, (u32, u32, u32)> = BTreeMap::new();
    for directory in &contract.directories {
        if directory.instance_id != instance_id {
            continue;
        }
        let rel = normalize_archive_path(&directory.path);
        if rel.is_empty() {
            continue;
        }
        validate_owner_pair(directory.uid, directory.gid, &rel)?;
        dirs.insert(rel, (directory.mode & 0o7777, directory.uid, directory.gid));
    }
    let mut payload: Vec<PayloadEntry> = Vec::new();
    for item in items.iter().filter(|item| item.instance_id == instance_id) {
        let rel = normalize_archive_path(&item.path);
        if rel.is_empty() {
            continue;
        }
        validate_owner_pair(item.uid, item.gid, &rel)?;
        match item.kind.as_str() {
            "dir" => {
                dirs.entry(rel).or_insert((item.mode & 0o7777, item.uid, item.gid));
            }
            "file" => {
                let source = snapshot_root.join(&item.path);
                let data = std::fs::read(&source).map_err(|error| {
                    xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &error, format!("无法读取 stage 快照文件 {}: {}", source.display(), error))
                })?;
                let sha = xpkg::sha256_bytes(&data);
                if data.len() as u64 != item.size || sha != item.sha256 {
                    return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                        "stage 快照文件摘要或大小不符: {} 期望 {} bytes/{} 实际 {} bytes/{}",
                        rel,
                        item.size,
                        item.sha256,
                        data.len(),
                        sha
                    ));
                }
                payload.push(PayloadEntry {
                    path: rel,
                    kind: "file".to_string(),
                    mode: item.mode & 0o7777,
                    uid: item.uid,
                    gid: item.gid,
                    size: item.size,
                    sha256: Some(sha),
                    target: None,
                    data: Some(data),
                });
            }
            "link" => {
                let target = item
                    .target
                    .clone()
                    .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("链接条目缺少 target: {}", rel)))?;
                payload.push(PayloadEntry {
                    path: rel,
                    kind: "symlink".to_string(),
                    mode: item.mode & 0o7777,
                    uid: item.uid,
                    gid: item.gid,
                    size: 0,
                    sha256: None,
                    target: Some(target),
                    data: None,
                });
            }
            other => return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("未知 stage item kind: {}", other)),
        }
    }
    let mut all_paths: BTreeSet<String> = dirs.keys().cloned().collect();
    all_paths.extend(payload.iter().map(|entry| entry.path.clone()));
    let mut required_dirs: BTreeSet<String> = BTreeSet::new();
    for path in &all_paths {
        let parts: Vec<&str> = path.split('/').collect();
        for end in 1..parts.len() {
            required_dirs.insert(parts[..end].join("/"));
        }
    }
    for required in required_dirs {
        if !dirs.contains_key(&required) {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                "Contract directories 缺少父目录属性: {}:{}",
                instance_id, required
            ));
        }
    }
    let mut entries: Vec<PayloadEntry> = dirs
        .into_iter()
        .map(|(rel, (mode, uid, gid))| PayloadEntry {
            path: rel,
            kind: "directory".to_string(),
            mode,
            uid,
            gid,
            size: 0,
            sha256: None,
            target: None,
            data: None,
        })
        .collect();
    entries.extend(payload);
    entries.sort_by(|left, right| {
        (
            left.path.split('/').count(),
            left.path.as_str(),
            left.kind.as_str(),
        )
            .cmp(&(
                right.path.split('/').count(),
                right.path.as_str(),
                right.kind.as_str(),
            ))
    });
    Ok(entries)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ArtifactEntry {
    layer: String,
    path: String,
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    sha256: Option<String>,
    target: Option<String>,
}

impl ArtifactEntry {
    fn to_json(&self) -> Value {
        json!({
            "layer": self.layer,
            "path": self.path,
            "kind": self.kind,
            "mode": self.mode,
            "uid": self.uid,
            "gid": self.gid,
            "size": self.size,
            "sha256": self.sha256,
            "target": self.target,
        })
    }
}

fn layer_rank(layer: &str) -> u8 {
    if layer == "data" { 0 } else { 1 }
}

fn sort_artifacts(entries: &mut Vec<ArtifactEntry>) {
    entries.sort_by(|left, right| {
        (layer_rank(&left.layer), left.path.as_str())
            .cmp(&(layer_rank(&right.layer), right.path.as_str()))
    });
}

struct TarMember {
    path: String,
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    target: Option<String>,
    data: Option<Vec<u8>>,
}

fn member_expected(layer: &str, member: &TarMember) -> Option<ArtifactEntry> {
    let path = normalize_archive_path(&member.path);
    if path.is_empty() || path == "." {
        return None;
    }
    let (size, sha256) = match member.kind.as_str() {
        "file" => {
            let data = member.data.as_deref().unwrap_or(&[]);
            (data.len() as u64, Some(xpkg::sha256_bytes(data)))
        }
        _ => (0, None),
    };
    Some(ArtifactEntry {
        layer: layer.to_string(),
        path,
        kind: member.kind.clone(),
        mode: member.mode & 0o7777,
        uid: member.uid,
        gid: member.gid,
        size,
        sha256,
        target: member.target.clone(),
    })
}

fn expected_entries_from_members(members: &[TarMember], controls: &[TarMember]) -> Result<Vec<ArtifactEntry>> {
    let mut entries: Vec<ArtifactEntry> = members
        .iter()
        .filter_map(|member| member_expected("data", member))
        .collect();
    entries.extend(
        controls
            .iter()
            .filter_map(|member| member_expected("control", member)),
    );
    for entry in &entries {
        validate_owner_pair(entry.uid, entry.gid, &entry.path)?;
    }
    sort_artifacts(&mut entries);
    Ok(entries)
}

fn put_tar_number(field: &mut [u8], value: u64) {
    let width = field.len();
    let octal_limit = 8u64.pow((width - 1) as u32);
    if value < octal_limit {
        let text = format!("{:0width$o}\0", value, width = width - 1);
        field.copy_from_slice(text.as_bytes());
        return;
    }
    let big = value.to_be_bytes();
    let offset = width.saturating_sub(big.len());
    for (index, slot) in field.iter_mut().enumerate() {
        *slot = if index < offset {
            0
        } else {
            big[index - offset]
        };
    }
    field[0] |= 0x80;
}

fn tar_name_parts(name: &str) -> Result<(String, String)> {
    let bytes = name.as_bytes();
    if bytes.len() <= 100 {
        return Ok((name.to_string(), String::new()));
    }
    for split in (1..name.len()).rev() {
        if name.as_bytes()[split] == b'/' {
            let prefix = &name[..split];
            let suffix = &name[split + 1..];
            if prefix.len() <= 155 && suffix.len() <= 100 && !suffix.is_empty() {
                return Ok((suffix.to_string(), prefix.to_string()));
            }
        }
    }
    crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("归档路径过长，无法写入 USTAR 头: {}", name))
}

fn write_tar(target: &Path, members: &[TarMember]) -> Result<()> {
    let mut output = File::create(target).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
    for member in members {
        let kind = member.kind.as_str();
        let archive_name = if kind == "directory" {
            if member.path == "." {
                "./".to_string()
            } else {
                format!("{}/", member.path.trim_end_matches('/'))
            }
        } else {
            member.path.clone()
        };
        let (name, prefix) = tar_name_parts(&archive_name)?;
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        if !prefix.is_empty() {
            header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        }
        put_tar_number(&mut header[100..108], (member.mode & 0o7777) as u64);
        put_tar_number(&mut header[108..116], member.uid as u64);
        put_tar_number(&mut header[116..124], member.gid as u64);
        let data = member.data.as_deref().unwrap_or(&[]);
        let size = if kind == "file" { data.len() as u64 } else { 0 };
        put_tar_number(&mut header[124..136], size);
        put_tar_number(&mut header[136..148], 0);
        header[148..156].fill(b' ');
        let typeflag = match kind {
            "file" => b'0',
            "directory" => b'5',
            "symlink" => b'2',
            "hardlink" => b'1',
            other => return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("不支持的归档条目类型: {}", other)),
        };
        header[156] = typeflag;
        if let Some(link) = &member.target {
            if link.len() > 100 {
                return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!("链接目标过长: {}", link));
            }
            header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        }
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u64 = header.iter().map(|byte| *byte as u64).sum();
        let checksum_text = format!("{:06o}\0 ", checksum);
        header[148..156].copy_from_slice(checksum_text.as_bytes());
        output.write_all(&header).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
        if kind == "file" && !data.is_empty() {
            output.write_all(data).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
            let remainder = data.len() % 512;
            if remainder != 0 {
                output
                    .write_all(&vec![0u8; 512 - remainder])
                    .map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
            }
        }
    }
    output
        .write_all(&vec![0u8; 1024])
        .map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
    output.sync_all().map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
    Ok(())
}

fn parse_tar_number(field: &[u8]) -> Result<u64> {
    if field[0] & 0x80 != 0 {
        let mut value: u64 = (field[0] & 0x7f) as u64;
        for byte in &field[1..] {
            value = value
                .checked_shl(8)
                .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "tar 数值溢出".to_string()))?
                | *byte as u64;
        }
        return Ok(value);
    }
    let text: String = field
        .iter()
        .copied()
        .take_while(|byte| *byte != 0)
        .map(|byte| byte as char)
        .collect();
    let text = text.trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8)
        .map_err(|_| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", format!("tar 数值字段非法: {:?}", text)))
}

fn parse_tar(bytes: &[u8], layer: &str) -> Result<Vec<ArtifactEntry>> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 512 <= bytes.len() {
        let header = &bytes[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name = String::from_utf8_lossy(
            &header[..100]
                .iter()
                .copied()
                .take_while(|byte| *byte != 0)
                .collect::<Vec<u8>>(),
        )
        .to_string();
        let prefix = String::from_utf8_lossy(
            &header[345..500]
                .iter()
                .copied()
                .take_while(|byte| *byte != 0)
                .collect::<Vec<u8>>(),
        )
        .to_string();
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{}/{}", prefix, name)
        };
        let mode = (parse_tar_number(&header[100..108])? as u32) & 0o7777;
        let uid = u32::try_from(parse_tar_number(&header[108..116])?)
            .map_err(|_| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "tar uid 超出范围".to_string()))?;
        let gid = u32::try_from(parse_tar_number(&header[116..124])?)
            .map_err(|_| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "tar gid 超出范围".to_string()))?;
        let size = parse_tar_number(&header[124..136])?;
        let typeflag = header[156];
        let linkname = String::from_utf8_lossy(
            &header[157..257]
                .iter()
                .copied()
                .take_while(|byte| *byte != 0)
                .collect::<Vec<u8>>(),
        )
        .to_string();
        offset += 512;
        let data_end = offset
            .checked_add(size as usize)
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STRATEGY_FAILED", "strategy", "tar 成员大小溢出".to_string()))?;
        if data_end > bytes.len() {
            return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "tar 成员数据截断".to_string());
        }
        let data = &bytes[offset..data_end];
        offset = data_end + ((512 - (data_end % 512)) % 512);
        let path = normalize_archive_path(&full_name);
        if path.is_empty() || path == "." {
            continue;
        }
        let (kind, entry_size, sha256, target) = match typeflag {
            b'0' | 0 => ("file", size, Some(xpkg::sha256_bytes(data)), None),
            b'5' => ("directory", 0, None, None),
            b'2' => ("symlink", 0, None, Some(linkname)),
            b'1' => ("hardlink", 0, None, Some(linkname)),
            other => {
                return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", format!(
                    "tar 包含不支持的成员类型 {:?}: {}",
                    other as char, path
                ))
            }
        };
        entries.push(ArtifactEntry {
            layer: layer.to_string(),
            path,
            kind: kind.to_string(),
            mode,
            uid,
            gid,
            size: entry_size,
            sha256,
            target,
        });
    }
    sort_artifacts(&mut entries);
    Ok(entries)
}

fn gzip_file(input: &Path, output: &Path) -> Result<()> {
    let file = File::create(output).map_err(|e| xpkg::XpkgError::from_io_error("E_STRATEGY_FAILED", "strategy", &e))?;
    let status = std::process::Command::new("gzip")
        .arg("-n")
        .arg("-c")
        .arg(input)
        .stdout(std::process::Stdio::from(file))
        .status()
        .map_err(|e| xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("无法执行 gzip: {}", e)))?;
    if !status.success() {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "gzip 压缩失败".to_string());
    }
    Ok(())
}

fn gunzip_bytes(input: &Path) -> Result<Vec<u8>> {
    let output = std::process::Command::new("gzip")
        .arg("-dc")
        .arg(input)
        .output()
        .map_err(|e| xpkg::XpkgError::io_categorized("E_STRATEGY_FAILED", "strategy", &e, format!("无法执行 gzip: {}", e)))?;
    if !output.status.success() {
        return crate::xpkg::err_categorized("E_STRATEGY_FAILED", "strategy", "gzip 解压失败".to_string());
    }
    Ok(output.stdout)
}

fn build_tar_artifact(
    target: &Path,
    wrapper_name: &str,
    payload: &[PayloadEntry],
    staging_dir: &Path,
) -> Result<Vec<ArtifactEntry>> {
    let mut members = Vec::new();
    members.push(TarMember {
        path: wrapper_name.to_string(),
        kind: "directory".to_string(),
        mode: 0o755,
        uid: 0,
        gid: 0,
        target: None,
        data: None,
    });
    for entry in payload {
        members.push(TarMember {
            path: format!("{}/{}", wrapper_name, entry.path),
            kind: entry.kind.clone(),
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            target: entry.target.clone(),
            data: entry.data.clone(),
        });
    }
    let expected = expected_entries_from_members(&members, &[])?;
    let raw = staging_dir.join(format!(
        "{}.raw",
        target
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "artifact".to_string())
    ));
    write_tar(&raw, &members)?;
    gzip_file(&raw, target)?;
    let _ = std::fs::remove_file(&raw);
    let decompressed = gunzip_bytes(target)?;
    let readback = parse_tar(&decompressed, "data")?;
    if readback != expected {
        return Err(xpkg::coded_err(
            "E_ARTIFACT_OWNER_INVALID",
            "artifact",
            None,
            format!(
                "tar 归档读回与 Contract 声明不一致: {}",
                target.display()
            ),
        ));
    }
    Ok(readback)
}

fn build_deb_artifact(
    target: &Path,
    contract: &Contract,
    instance_id: &str,
    meta: &crate::deb::DebControlMetadata,
    probe_names: &BTreeSet<String>,
    payload: &[PayloadEntry],
    staging_dir: &Path,
) -> Result<Vec<ArtifactEntry>> {
    let package = contract
        .packages
        .iter()
        .find(|package| package.instance_id == instance_id)
        .ok_or_else(|| {
            xpkg::XpkgError::new_categorized(
                "E_STRATEGY_FAILED",
                "strategy",
                format!("Contract 缺少实例: {}", instance_id),
            )
        })?;
    let entries = payload
        .iter()
        .map(|entry| crate::deb_builder::DebPayloadEntry {
            path: crate::deb_builder::join_prefix(&package.logical_prefix, &entry.path),
            kind: match entry.kind.as_str() {
                "directory" | "dir" => "dir".to_string(),
                "symlink" | "link" => "link".to_string(),
                other => other.to_string(),
            },
            mode: entry.mode & 0o7777,
            uid: entry.uid,
            gid: entry.gid,
            target: entry.target.clone(),
            data: entry.data.clone(),
        })
        .collect();
    let spec = crate::deb::build_deb_spec(contract, instance_id, meta, probe_names, entries)
        .map_err(|error| {
            xpkg::XpkgError::new_categorized(
                "E_STRATEGY_FAILED",
                "strategy",
                format!("deb 规范校验失败: {}", error.message),
            )
        })?;
    let built = crate::deb_builder::build_deb(&spec, target, staging_dir, "E_STRATEGY_FAILED", "strategy")?;
    Ok(built
        .into_iter()
        .map(|entry| ArtifactEntry {
            layer: entry.layer,
            path: entry.path,
            kind: entry.kind,
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            size: entry.size,
            sha256: entry.sha256,
            target: entry.target,
        })
        .collect())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StagePackages {
    spec: String,
    #[serde(rename = "type")]
    kind: String,
    probe_names: BTreeSet<String>,
    packages: BTreeMap<String, crate::deb::DebControlMetadata>,
}

fn load_stage_packages(
    stage_root: &Path,
    contract: &Contract,
) -> Result<(BTreeMap<String, crate::deb::DebControlMetadata>, BTreeSet<String>)> {
    let path = stage_root.join("packages.json");
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
        xpkg::XpkgError::io_categorized(
            "E_STRATEGY_FAILED",
            "strategy",
            &error,
            format!("读取 stage packages.json 失败 {}: {}", path.display(), error),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(xpkg::XpkgError::new_categorized(
            "E_STRATEGY_FAILED",
            "strategy",
            format!("stage packages.json 必须是普通文件且不得为符号链接: {}", path.display()),
        ));
    }
    let value = crate::json_io::read_strict_json_for(&path, "E_STRATEGY_FAILED", "strategy")?;
    let parsed: StagePackages = serde_json::from_value(value).map_err(|error| {
        xpkg::XpkgError::io_categorized(
            "E_STRATEGY_FAILED",
            "strategy",
            &error,
            format!("stage packages.json 非法: {}", error),
        )
    })?;
    if parsed.spec != "xpn/4" || parsed.kind != "stage-packages" {
        return Err(xpkg::XpkgError::new_categorized(
            "E_STRATEGY_FAILED",
            "strategy",
            "stage packages.json 的 spec/type 必须为 xpn/4 stage-packages".to_string(),
        ));
    }
    if parsed.packages.len() != contract.packages.len() {
        return Err(xpkg::XpkgError::new_categorized(
            "E_STRATEGY_FAILED",
            "strategy",
            "stage packages.json 实例集合与 Contract 不一致".to_string(),
        ));
    }
    for package in &contract.packages {
        let meta = parsed.packages.get(&package.instance_id).ok_or_else(|| {
            xpkg::XpkgError::new_categorized(
                "E_STRATEGY_FAILED",
                "strategy",
                format!("stage packages.json 缺少实例: {}", package.instance_id),
            )
        })?;
        meta.validate_against(package).map_err(|error| {
            xpkg::XpkgError::new_categorized(
                "E_STRATEGY_FAILED",
                "strategy",
                format!("stage packages.json 元数据与 Contract 不一致: {}", error.message),
            )
        })?;
    }
    Ok((parsed.packages, parsed.probe_names))
}

fn package_name(instance_id: &str) -> String {
    instance_id
        .split('#')
        .next()
        .unwrap_or(instance_id)
        .trim_start_matches("package:")
        .to_string()
}

fn file_stem(package_name: &str, instance_id: &str) -> String {
    let scope = instance_id.split('#').nth(1).unwrap_or("default");
    format!("{}-{}", package_name, scope)
}

/// 供 artifact-manifest 使用者按 instance 查找 artifacts。
#[allow(dead_code)]
pub fn artifacts_by_instance(manifest: &Value) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for item in manifest["items"].as_array().into_iter().flatten() {
        if let (Some(instance_id), Some(artifact)) =
            (item["instance_id"].as_str(), item["artifact"].as_str())
        {
            map.insert(instance_id.to_string(), artifact.to_string());
        }
    }
    map
}
