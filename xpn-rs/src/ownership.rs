//! 跨实例文件所有权索引（IOD-006-R3 / IOD-010 统一索引引用模型）。
//!
//! `.xpn/files/index.json` 严格按冻结 `file-ownership.v4.schema.json` 生成；
//! 实例 file-ledger 仍是每个实例的声明历史，索引记录物理路径的当前有效 owner。

use crate::state::StateDb;
use crate::xpkg::{Result, XpkgError};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const EMPTY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub fn empty_index() -> Value {
    json!({"spec": "xpn/4", "type": "file-ownership", "paths": {}})
}

pub fn index_path(db: &StateDb) -> PathBuf {
    db.dir.join("files").join("index.json")
}

pub fn external_dirs_path(db: &StateDb) -> PathBuf {
    db.dir.join("files").join("external-dirs.json")
}

/// O2-04：状态目录持久化一致性校验（从 state 移出，避免 state↔ownership 环）。
pub fn validate_state_storage(db: &StateDb) -> Result<()> {
    validate_external_dirs(db)?;
    let has_ledgers = walkdir::WalkDir::new(db.dir.join("files"))
        .into_iter()
        .flatten()
        .any(|entry| {
            entry.file_type().is_file()
                && entry.path().extension().is_some_and(|ext| ext == "json")
        });
    let mut has_committed_history = false;
    for entry in std::fs::read_dir(db.dir.join("operations"))
        .into_iter()
        .flatten()
        .flatten()
    {
        let dir = entry.path();
        if std::fs::symlink_metadata(&dir)
            .map(|metadata| !metadata.is_dir() || metadata.file_type().is_symlink())
            .unwrap_or(true)
        {
            continue;
        }
        let transaction = dir.join("transaction.json");
        if !transaction.is_file() {
            continue;
        }
        let value = crate::action::read_json(&transaction)?;
        if value["status"] == "committed" && dir.join("state.after.json").is_file() {
            has_committed_history = true;
            break;
        }
    }
    if !db.has_state()
        && (has_ledgers || has_committed_history || db.dir.join("successful-install.json").is_file())
    {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
            "安装状态 installed.json 缺失: {} 仍有数据;请用 history 找到最近 committed 操作并恢复其 state.after.json,或显式清理后重装",
            db.dir.display()
        ));
    }
    if db.has_state() {
        let state = db.load()?;
        let revision = db.revision()?;
        if state.generation != revision {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
                "状态 generation 与 revision 不一致: {} != {}",
                state.generation, revision
            ));
        }
    }
    let pointer = db.dir.join("successful-install.json");
    if pointer.is_file() {
        let value = crate::action::pointer(&pointer)?;
        let recorded = value["output"]["installed"].as_str().unwrap_or("");
        if !recorded.is_empty() && Path::new(recorded) != db.state_file() {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
                "安装根已迁移:记录为 {},当前为 {};请回到原根操作,或使用归档介质在新根重新安装",
                recorded,
                db.state_file().display()
            ));
        }
        let operation_path = value["operation"]
            .as_str()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| {
                crate::xpkg::XpkgError::new_categorized(
                    "E_STATE_FAILED",
                    "state",
                    "成功指针缺少 operation 路径".to_string(),
                )
            })?;
        let operation = crate::action::read_json(Path::new(operation_path))?;
        if ["spec", "operate_id", "status", "stage"]
            .iter()
            .any(|field| operation[*field] != value["record"][*field])
        {
            return crate::xpkg::err_categorized(
                "E_STATE_FAILED",
                "state",
                "成功指针与磁盘 operation 的身份、状态或阶段不一致".to_string(),
            );
        }
        let archived_state = Path::new(operation_path)
            .parent()
            .ok_or_else(|| {
                crate::xpkg::XpkgError::new_categorized(
                    "E_STATE_FAILED",
                    "state",
                    "成功指针 operation 路径缺少目录".to_string(),
                )
            })?
            .join("state.after.json");
        crate::action::pointer_with_hash(&pointer, &archived_state)?;
    }
    Ok(())
}

pub fn validate_index(value: &Value) -> Result<()> {
    if value["spec"].as_str() != Some("xpn/4") || value["type"] != "file-ownership" {
        return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", "file-ownership index spec/type 不符".to_string());
    }
    let Some(object) = value.as_object() else {
        return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", "file-ownership index 必须是对象".to_string());
    };
    for field in object.keys() {
        if !["spec", "type", "paths"].contains(&field.as_str()) {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership index 包含未知字段 {}", field));
        }
    }
    let Some(paths) = value["paths"].as_object() else {
        return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", "file-ownership index paths 必须是对象".to_string());
    };
    for (path, entry) in paths {
        if !path.starts_with('/') {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 路径不是绝对路径: {}", path));
        }
        let Some(object) = entry.as_object() else {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 条目必须是对象: {}", path));
        };
        for field in object.keys() {
            if ![
                "kind", "sha256", "mode", "uid", "gid", "owners", "shared",
            ]
            .contains(&field.as_str())
            {
                return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                    "file-ownership 条目包含未知字段 {}: {}",
                    path, field
                ));
            }
        }
        if !["file", "link", "dir"].contains(&entry["kind"].as_str().unwrap_or("")) {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 条目 kind 非法: {}", path));
        }
        if !entry["sha256"]
            .as_str()
            .is_some_and(crate::xpkg::is_sha256)
        {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 条目 sha256 非法: {}", path));
        }
        for field in ["mode", "uid", "gid"] {
            if !entry[field].is_u64() {
                return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                    "file-ownership 条目 {} 非法: {}",
                    field, path
                ));
            }
        }
        if entry["mode"].as_u64().unwrap_or(u64::MAX) > 0o7777 {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 条目 mode 越界: {}", path));
        }
        if !entry["shared"].is_boolean() {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 条目 shared 必须是布尔值: {}", path));
        }
        let Some(owners) = entry["owners"].as_array() else {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 条目 owners 必须是数组: {}", path));
        };
        if owners.is_empty() {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 条目 owners 不能为空: {}", path));
        }
        let path_ref = Path::new(path);
        if !path_ref.is_absolute()
            || path_ref.components().any(|component| {
                matches!(
                    component,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                "file-ownership 路径必须为规范绝对路径: {}",
                path
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for owner in owners {
            let Some(owner) = owner.as_str().filter(|owner| !owner.is_empty()) else {
                return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("file-ownership 条目 owner 非法: {}", path));
            };
            let instance = crate::identity::InstanceId::parse(owner)?;
            if !matches!(instance, crate::identity::InstanceId::Package { .. }) {
                return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                    "file-ownership 条目 owner 不是 package 实例: {} ({})",
                    owner, path
                ));
            }
            if !seen.insert(owner) {
                return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                    "file-ownership 条目 owner 重复 {}: {}",
                    owner, path
                ));
            }
        }
        // D-UR-07：取消共享物理路径，索引只接受单一有效 owner + shared=false。
        if owners.len() != 1 || entry["shared"].as_bool() != Some(false) {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                "file-ownership 条目必须为单一有效 owner（D-UR-07 零兼容）: {}",
                path
            ));
        }
    }
    Ok(())
}

pub fn load_index_file(db: &StateDb) -> Result<Option<Value>> {
    let path = index_path(db);
    if !path.is_file() {
        return Ok(None);
    }
    let value = crate::action::read_json(&path)?;
    validate_index(&value)?;
    Ok(Some(value))
}

/// 校验 ownership index 与全部实例账本一致（D-UR-06/07 fail-closed）。
/// 单一有效 owner 必须在其账本中声明该路径，且 kind/摘要/mode/uid/gid 与账本一致；
/// 所有账本声明路径必须在索引中存在（被后写入者覆盖的路径允许 owner 指向当前
/// 有效 owner，但该 owner 的账本必须声明并匹配该路径）。
pub fn validate_index_against_state(
    db: &StateDb,
    state: &crate::state::State,
    index: &Value,
) -> Result<()> {
    validate_index(index)?;
    #[derive(Clone)]
    struct Claim {
        kind: String,
        sha256: Option<String>,
        mode: u64,
        uid: u64,
        gid: u64,
    }
    let mut claims: BTreeMap<String, BTreeMap<String, Claim>> = BTreeMap::new();
    for instance_id in state.packages.keys() {
        let ledger = db.require_files_db(instance_id)?;
        let root = PathBuf::from(ledger["root"].as_str().unwrap_or(""));
        let prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
        let mut entries = BTreeMap::new();
        for (relative, meta) in ledger["files"].as_object().into_iter().flatten() {
            let physical = crate::profile::physical_path(&root, prefix, relative)?;
            entries.insert(
                physical.to_string_lossy().to_string(),
                Claim {
                    kind: "file".to_string(),
                    sha256: meta["sha256"].as_str().map(str::to_string),
                    mode: meta["mode"].as_u64().unwrap_or(0),
                    uid: meta["uid"].as_u64().unwrap_or(0),
                    gid: meta["gid"].as_u64().unwrap_or(0),
                },
            );
        }
        for (relative, target) in ledger["links"].as_object().into_iter().flatten() {
            let physical = crate::profile::physical_path(&root, prefix, relative)?;
            entries.insert(
                physical.to_string_lossy().to_string(),
                Claim {
                    kind: "link".to_string(),
                    sha256: target
                        .as_str()
                        .map(|text| crate::xpkg::sha256_bytes(text.as_bytes())),
                    mode: u64::MAX,
                    uid: u64::MAX,
                    gid: u64::MAX,
                },
            );
        }
        for directory in ledger["directories"].as_array().into_iter().flatten() {
            let relative = directory["path"].as_str().unwrap_or("/");
            let physical = if relative == "/" {
                crate::profile::physical_prefix(&root, prefix)?
            } else {
                crate::profile::physical_path(&root, prefix, relative)?
            };
            entries.insert(
                physical.to_string_lossy().to_string(),
                Claim {
                    kind: "dir".to_string(),
                    sha256: None,
                    mode: directory["mode"].as_u64().unwrap_or(0),
                    uid: directory["uid"].as_u64().unwrap_or(0),
                    gid: directory["gid"].as_u64().unwrap_or(0),
                },
            );
        }
        for physical in entries.keys() {
            if entry(index, physical).is_none() {
                return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                    "ledger 路径缺少 ownership 记录: {}: {}",
                    instance_id, physical
                ));
            }
        }
        claims.insert(instance_id.clone(), entries);
    }
    let paths = index["paths"]
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_OWNERSHIP_INVALID", "state", "ownership index paths 非法".to_string()))?;
    for (physical, entry_value) in paths {
        let owners: Vec<&str> = entry_value["owners"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if owners.len() != 1 || entry_value["shared"].as_bool() != Some(false) {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                "ownership 条目不是单有效 owner（D-UR-07）: {}",
                physical
            ));
        }
        let owner = owners[0];
        if !state.packages.contains_key(owner) {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                "ownership 包含未知 owner {}: {}",
                owner, physical
            ));
        }
        let claim = claims
            .get(owner)
            .and_then(|entries| entries.get(physical))
            .ok_or_else(|| {
                XpkgError::new_categorized("E_OWNERSHIP_INVALID", "state", format!(
                    "ownership owner 未在账本声明该路径: {}: {}",
                    owner, physical
                ))
            })?;
        if entry_value["kind"].as_str() != Some(claim.kind.as_str()) {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                "ownership kind 与 owner 账本不一致: {}: {}",
                owner, physical
            ));
        }
        match claim.kind.as_str() {
            "file" => {
                if entry_value["sha256"].as_str() != claim.sha256.as_deref()
                    || entry_value["mode"].as_u64() != Some(claim.mode)
                    || entry_value["uid"].as_u64() != Some(claim.uid)
                    || entry_value["gid"].as_u64() != Some(claim.gid)
                {
                    return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                        "ownership 文件属性与 owner 账本不一致: {}: {}",
                        owner, physical
                    ));
                }
            }
            "dir" => {
                if entry_value["mode"].as_u64() != Some(claim.mode)
                    || entry_value["uid"].as_u64() != Some(claim.uid)
                    || entry_value["gid"].as_u64() != Some(claim.gid)
                {
                    return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                        "ownership 目录属性与 owner 账本不一致: {}: {}",
                        owner, physical
                    ));
                }
            }
            "link" => {
                if entry_value["sha256"].as_str() != claim.sha256.as_deref() {
                    return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                        "ownership 链接摘要与 owner 账本不一致: {}: {}",
                        owner, physical
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// D-UR-06：运行期不得静默重建 ownership index；缺失即 fail-closed。
/// 仅空状态（无已安装实例）允许返回空索引用于首次安装。
pub fn load_or_rebuild(
    db: &StateDb,
    state: &crate::state::State,
) -> Result<Value> {
    match load_index_file(db)? {
        Some(value) => Ok(value),
        None if state.packages.is_empty() => Ok(empty_index()),
        None => Err(crate::xpkg::coded_err(
            "E_OWNERSHIP_INDEX_MISSING",
            "state",
            Some("/files/index.json"),
            "ownership index 缺失；按 D-UR-06 fail-closed，拒绝静默重建".to_string(),
        )),
    }
}

pub fn save_index(db: &StateDb, index: &Value) -> Result<()> {
    validate_index(index)?;
    let path = index_path(db);
    crate::action::write_json_atomic(&path, index)
}

pub fn entry<'a>(index: &'a Value, physical: &str) -> Option<&'a Value> {
    index["paths"].get(physical)
}

pub fn entry_owners(index: &Value, physical: &str) -> Vec<String> {
    entry(index, physical)
        .and_then(|entry| entry["owners"].as_array())
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect()
}

pub fn attrs_match(
    entry: &Value,
    kind: &str,
    sha256: &str,
    mode: u64,
    uid: u64,
    gid: u64,
) -> bool {
    entry["kind"].as_str() == Some(kind)
        && entry["sha256"].as_str() == Some(sha256)
        && entry["mode"].as_u64() == Some(mode)
        && entry["uid"].as_u64() == Some(uid)
        && entry["gid"].as_u64() == Some(gid)
}

/// D-UR-07：取消共享物理路径概念，路径只有单一有效 owner（后写入者）。
/// 属性一致时仍更新为当前写入者；否则覆盖并将旧 owner 账本保留为 superseded。
pub fn upsert_owned(
    index: &mut Value,
    physical: &str,
    kind: &str,
    sha256: &str,
    mode: u64,
    uid: u64,
    gid: u64,
    owner: &str,
) -> bool {
    let paths = index
        .as_object_mut()
        .unwrap()
        .entry("paths")
        .or_insert_with(|| json!({}));
    let paths = paths.as_object_mut().unwrap();
    if let Some(existing) = paths.get_mut(physical) {
        let matched = attrs_match(existing, kind, sha256, mode, uid, gid);
        *existing = json!({
            "kind": kind,
            "sha256": sha256,
            "mode": mode,
            "uid": uid,
            "gid": gid,
            "owners": [owner],
            "shared": false,
        });
        return matched;
    }
    paths.insert(
        physical.to_string(),
        json!({
            "kind": kind,
            "sha256": sha256,
            "mode": mode,
            "uid": uid,
            "gid": gid,
            "owners": [owner],
            "shared": false,
        }),
    );
    false
}

/// D-UR-07：目录同样只有单一有效 owner（后写入者）；旧 owner 账本保留为 superseded。
pub fn upsert_directory(
    index: &mut Value,
    physical: &str,
    mode: u64,
    uid: u64,
    gid: u64,
    owner: &str,
) {
    let paths = index
        .as_object_mut()
        .unwrap()
        .entry("paths")
        .or_insert_with(|| json!({}));
    let paths = paths.as_object_mut().unwrap();
    paths.insert(
        physical.to_string(),
        json!({
            "kind": "dir",
            "sha256": EMPTY_SHA256,
            "mode": mode,
            "uid": uid,
            "gid": gid,
            "owners": [owner],
            "shared": false,
        }),
    );
}

/// 移除某个 owner 的引用；返回剩余 owners。空引用时删除路径条目。
pub fn remove_owner(index: &mut Value, physical: &str, owner: &str) -> Vec<String> {
    let Some(paths) = index["paths"].as_object_mut() else {
        return Vec::new();
    };
    let Some(existing) = paths.get_mut(physical) else {
        return Vec::new();
    };
    let mut owners: Vec<String> = existing["owners"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|item| *item != owner)
        .map(str::to_string)
        .collect();
    owners.sort();
    if owners.is_empty() {
        paths.remove(physical);
        return owners;
    }
    existing["owners"] = json!(owners);
    existing["shared"] = json!(owners.len() > 1);
    owners
}

fn external_dirs(db: &StateDb) -> Result<Vec<String>> {
    let path = external_dirs_path(db);
    match std::fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.is_file() => {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!("外部目录标记不是普通文件: {}", path.display()));
        }
        Ok(_) => {}
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(Vec::new());
        }
        Err(error) => return Err(XpkgError::from_io_error("E_OWNERSHIP_INVALID", "state", &error)),
    }
    let value = crate::action::read_json(&path)?;
    let items = value
        .as_array()
        .ok_or_else(|| XpkgError::new_categorized("E_OWNERSHIP_INVALID", "state", format!("外部目录标记必须是数组: {}", path.display())))?;
    let mut result = Vec::new();
    for item in items {
        let physical = item
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_OWNERSHIP_INVALID", "state", format!("外部目录标记包含非字符串项: {}", path.display())))?;
        if !Path::new(physical).is_absolute()
            || Path::new(physical)
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return crate::xpkg::err_categorized("E_OWNERSHIP_INVALID", "state", format!(
                "外部目录标记包含非法路径: {}",
                physical
            ));
        }
        if !result.iter().any(|existing| existing == physical) {
            result.push(physical.to_string());
        }
    }
    result.sort();
    Ok(result)
}

pub fn validate_external_dirs(db: &StateDb) -> Result<()> {
    external_dirs(db).map(|_| ())
}

pub fn mark_external_dir(db: &StateDb, physical: &str) -> Result<()> {
    let path = external_dirs_path(db);
    let mut list = external_dirs(db)?;
    if !list.iter().any(|item| item == physical) {
        list.push(physical.to_string());
        list.sort();
        crate::action::write_json_atomic(&path, &json!(list))?;
    }
    Ok(())
}

pub fn is_external_dir(db: &StateDb, physical: &str) -> Result<bool> {
    Ok(external_dirs(db)?.iter().any(|item| item == physical))
}

/// 事务快照：记录操作前索引（或“不存在”标记）。
pub fn snapshot_index(
    dir: &Path,
    db: &StateDb,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let source = index_path(db);
    let snapshot = dir.join("files-index.before.json");
    let absent = dir.join("files-index.before.absent");
    if source.is_file() {
        crate::action::copy_json_atomic_with_sync(&source, &snapshot, Some(sync))?;
        crate::atomic_fs::remove_file_synced(&absent)?;
    } else {
        if snapshot.exists() {
            crate::atomic_fs::remove_file_synced(&snapshot)?;
        }
        let (root, resolved) = crate::pathguard::resolve_trusted_io_path(&absent)?;
        crate::atomic_fs::write_bytes_atomic(
            &root,
            &resolved,
            b"absent\n",
            0o600,
            unsafe { libc::geteuid() },
            unsafe { libc::getegid() },
            Some(sync),
        )?;
    }
    Ok(())
}

pub fn restore_index_snapshot(
    dir: &Path,
    db: &StateDb,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<bool> {
    let snapshot = dir.join("files-index.before.json");
    let absent = dir.join("files-index.before.absent");
    let target = index_path(db);
    if snapshot.is_file() {
        validate_index(&crate::action::read_json(&snapshot)?)?;
        crate::action::copy_json_atomic_with_sync(&snapshot, &target, Some(sync))?;
        return Ok(true);
    }
    if absent.is_file() {
        if target.is_file() {
            crate::atomic_fs::remove_file_synced(&target)?;
        }
        return Ok(true);
    }
    Ok(false)
}
