//! 安装事务:旧状态快照、tar 文件备份、deb 恢复副本与中断恢复。

use crate::pathguard::PathGuard;
use crate::state::{PkgInfo, State, StateDb};
use crate::xpkg::{Result, XpkgError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[cfg(test)]
thread_local! {
    static TEST_FAIL_COMMIT_META: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn set_test_fail_commit_meta(value: bool) {
    TEST_FAIL_COMMIT_META.with(|flag| flag.set(value));
}

/// O2-04：持锁恢复编排从 state 移入 transaction（保留缺失/损坏精确错误与恢复顺序）。
pub fn lock_recover(db: &StateDb) -> Result<(crate::state::StateLock, bool)> {
    let lock = db.lock()?;
    let pending = !pending_operations(db)?.is_empty();
    if pending {
        recover_all(db)?;
        crate::ownership::validate_state_storage(db)?;
    } else {
        crate::ownership::validate_state_storage(db)?;
        recover_all(db)?;
    }
    Ok((lock, pending))
}

fn operation_sequence(dir: &Path) -> Option<u64> {
    if dir.symlink_metadata().ok()?.file_type().is_symlink() {
        return None;
    }
    let operation = crate::action::read_json(&dir.join("operation.json")).ok()?;
    operation["history_seq"].as_u64()
}

fn new_operation_id(db: &StateDb, sync: &mut crate::atomic_fs::DirectorySync) -> Result<(String, u64)> {
    crate::atomic_fs::create_dir_all_synced(&db.dir)?;
    let counter = db.dir.join("next-operation-id");
    let stored = match std::fs::symlink_metadata(&counter) {
        Ok(metadata) if !metadata.is_file() => {
            return Err(XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("操作序号计数器损坏: {}", counter.display())));
        }
        Ok(_) => Some(
            crate::action::read_json(&counter)?
                .as_u64()
                .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("操作序号计数器损坏: {}", counter.display())))?,
        ),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            None
        }
        Err(error) => return Err(XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &error)),
    };
    let maximum = std::fs::read_dir(db.dir.join("operations"))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| operation_sequence(&entry.path()))
        .max()
        .unwrap_or(0);
    let sequence = stored.unwrap_or(1).max(
        maximum
            .checked_add(1)
            .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "操作序号已耗尽,无法创建新操作".to_string()))?,
    );
    let next = sequence
        .checked_add(1)
        .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "操作序号已耗尽,无法创建新操作".to_string()))?;
    crate::action::write_json_atomic_with_sync(&counter, &json!(next), Some(sync))?;
    Ok((crate::action::operation_id()?, sequence))
}

fn write_operation_status(
    dir: &Path,
    status: &str,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let path = dir.join("operation.json");
    let mut value: Value = if path.is_file() {
        read_json_file(&path)?
    } else {
        json!({})
    };
    value["operate_id"] = json!(dir.file_name().unwrap().to_string_lossy());
    value["status"] = json!(status);
    crate::action::write_json_atomic_with_sync(&path, &value, Some(sync))
}

fn write_operation_stage(
    dir: &Path,
    stage: &str,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let path = dir.join("operation.json");
    let mut value = read_json_file(&path)?;
    value["stage"] = json!(stage);
    crate::action::write_json_atomic_with_sync(&path, &value, Some(sync))
}

fn write_operation_result(
    dir: &Path,
    status: &str,
    stage: &str,
    outputs: Value,
    error: Value,
    recovery: &str,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let operation = read_json_file(&dir.join("operation.json"))?;
    let mut result = crate::action::operation_result(
        &operation,
        status,
        stage,
        outputs.clone(),
        error,
        recovery,
    );
    if let Some(trust) = operation["signature"].get("trust").filter(|value| value.is_object()) {
        if !result["outputs"].is_object() {
            result["outputs"] = json!({});
        }
        if let Some(outputs) = result["outputs"].as_object_mut() {
            outputs.insert("trust".to_string(), trust.clone());
        }
    }
    let plan = dir.join("plan.json");
    if plan.is_file() {
        let plan_value = read_json_file(&plan)?;
        let digest = plan_value["plan_digest"].as_str().ok_or_else(|| {
            crate::xpkg::coded_err(
                "E_PLAN_DIGEST_INVALID",
                "plan_digest",
                Some("plan_digest"),
                "归档 plan 缺少 plan_digest".to_string(),
            )
        })?;
        result["plan_digest"] = json!(digest);
        result["plan_file_sha256"] = json!(crate::xpkg::sha256_file(&plan)?);
    }
    if outputs.get("external_effects").is_some_and(|value| !value.is_null()) {
        result["external_effects"] = outputs["external_effects"].clone();
    }
    crate::action::write_json_atomic_with_sync(&dir.join("result.json"), &result, Some(sync))
}

pub fn record_failure(db: &StateDb, error: &XpkgError) -> Result<()> {
    let mut sync = crate::atomic_fs::DirectorySync::new();
    let pid = std::process::id();
    let mut dirs = operation_dirs(db);
    dirs.reverse();
    for dir in dirs {
        let path = dir.join("operation.json");
        if !path.is_file() {
            continue;
        }
        let attempt = (|| -> Result<()> {
            let mut operation = read_json_file(&path)?;
            if operation["pid"].as_u64() != Some(pid as u64) {
                return Ok(());
            }
            let transaction_path = dir.join("transaction.json");
            let transaction = if transaction_path.is_file() {
                read_json_file(&transaction_path)?
            } else {
                json!({})
            };
            let transaction_status = transaction["status"].as_str().unwrap_or("");
            if transaction_status == "committed" {
                // committed 是唯一提交判定：提交后的失败不得把 operation 改写为 failed。
                return Ok(());
            }
            let recovered = transaction_status == "recovered";
            let stage = operation["stage"].as_str().unwrap_or("unknown").to_string();
            let status = if recovered { "recovered" } else { "failed" };
            operation["status"] = json!(status);
            crate::action::write_json_atomic_with_sync(&path, &operation, Some(&mut sync))?;
            let mut outputs = operation_outputs(&dir);
            if let Ok(attempts) = read_json_file(&db.dir.join("failure-attempts.json")) {
                outputs["failure_attempts"] = attempts["attempts"].clone();
                outputs["failure_completed"] = attempts["completed"].clone();
            }
            write_operation_result(
                &dir,
                status,
                &stage,
                outputs,
                crate::action::structured_error_from(error),
                if recovered { "completed" } else { "not_needed" },
                &mut sync,
            )
        })();
        // 即使写入中途失败，也尽力同步已入批次的目录，避免静默丢弃待同步项。
        let sync_result = sync.sync_all();
        match (attempt, sync_result) {
            (Ok(()), Ok(())) => {}
            (Ok(()), Err(sync_error)) => return Err(sync_error),
            (Err(write_error), Ok(())) => return Err(write_error),
            (Err(write_error), Err(sync_error)) => {
                return Err(XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("{};{}", write_error, sync_error)))
            }
        }
        // attempt==Ok(()) 可能表示“不是当前 pid 的 operation”，继续查找。
        let operation = read_json_file(&path)?;
        if operation["pid"].as_u64() == Some(pid as u64) {
            return Ok(());
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TxMeta {
    status: String,
    completed: Vec<String>,
    inflight: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Recovery {
    instance_id: String,
    provider: String,
    build_id: String,
    action: String,
    new_strategy: String,
    new_root: PathBuf,
    new_prefix: String,
    new_files: Value,
    old_info: Option<PkgInfo>,
    old_files: Option<Value>,
    backup_dir: Option<PathBuf>,
    #[serde(default)]
    backup_hashes: BTreeMap<String, String>,
    old_deb: Option<PathBuf>,
    #[serde(default)]
    new_deb: Option<PathBuf>,
}

fn validate_recovery_document(recovery: &Recovery) -> Result<()> {
    let instance = crate::identity::InstanceId::parse(&recovery.instance_id)?;
    instance.validate_fields(
        &recovery.provider,
        instance.name(),
        instance.scope(),
        Some(&recovery.build_id),
    )?;
    if !matches!(instance, crate::identity::InstanceId::Package { .. }) {
        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "package-change 的实例不是 package".to_string());
    }
    if !["tar", "deb"].contains(&recovery.new_strategy.as_str())
        || !recovery.new_root.is_absolute()
        || !Path::new(&recovery.new_prefix).is_absolute()
        || Path::new(&recovery.new_prefix)
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
            "恢复记录的 root/prefix/strategy 非法: {}",
            recovery.instance_id
        ));
    }
    crate::state::validate_embedded_ledger(
        &recovery.new_files,
        &recovery.instance_id,
        &recovery.new_root,
    )?;
    if recovery.old_info.is_some() != recovery.old_files.is_some() {
        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
            "恢复记录 old_info 与 old_files 必须成对出现: {}",
            recovery.instance_id
        ));
    }
    if let Some(info) = &recovery.old_info {
        instance.validate_fields(
            &info.provider,
            &info.name,
            info.scope.as_deref(),
            Some(&info.build_id),
        )?;
    }
    if let Some(files) = &recovery.old_files {
        let root = files["root"]
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "旧文件账缺少 root".to_string()))?;
        if !Path::new(root).is_absolute() {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "旧文件账 root 不是绝对路径".to_string());
        }
        crate::state::validate_file_ledger(files, &recovery.instance_id, Path::new(root))?;
    }
    for (relative, digest) in &recovery.backup_hashes {
        crate::identity::PackageRelativePath::parse(relative)?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("恢复备份摘要非法: {}", relative));
        }
    }
    for path in [&recovery.backup_dir, &recovery.old_deb, &recovery.new_deb]
        .into_iter()
        .flatten()
    {
        if !path.is_absolute() {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("恢复档案路径不是绝对路径: {}", path.display()));
        }
    }
    Ok(())
}

/// O0-01：remove 在破坏性动作之前持久化的恢复选项。
///
/// 事务恢复必须严格读取本文件（缺失/损坏 fail-closed），不得再依赖成功后
/// 才写入的 `result.json.outputs.kept`。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryOptions {
    pub command: String,
    pub caller: String,
    pub targets: Vec<String>,
    pub ordered: Vec<String>,
    pub kept: Vec<String>,
    pub removed: Vec<String>,
    pub directories: Vec<String>,
    pub allow_breaking_deps: bool,
    pub purge_conffiles: bool,
}

fn recovery_options_path(dir: &Path) -> PathBuf {
    dir.join("recovery-options.json")
}

fn recovery_options_error(message: String) -> XpkgError {
    crate::xpkg::coded_err(
        "E_RECOVERY_SNAPSHOT_INVALID",
        "recovery",
        Some("/recovery-options.json"),
        message,
    )
}

fn validate_recovery_path(field: &str, path: &str) -> Result<()> {
    let candidate = Path::new(path);
    if !candidate.is_absolute()
        || candidate == Path::new("/")
        || candidate
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(recovery_options_error(format!(
            "恢复选项 {} 路径非法: {}",
            field, path
        )));
    }
    Ok(())
}

fn validate_recovery_options(options: &RecoveryOptions) -> Result<()> {
    if options.command != "remove" {
        return Err(recovery_options_error(format!(
            "恢复选项 command 非法: {}",
            options.command
        )));
    }
    if !["cli", "apply"].contains(&options.caller.as_str()) {
        return Err(recovery_options_error(format!(
            "恢复选项 caller 非法: {}",
            options.caller
        )));
    }
    if options.targets.is_empty() || options.ordered.is_empty() {
        return Err(recovery_options_error(
            "恢复选项缺少 targets/ordered".to_string(),
        ));
    }
    for id in options.targets.iter().chain(options.ordered.iter()) {
        crate::identity::InstanceId::parse(id)?;
    }
    for (field, values) in [
        ("kept", &options.kept),
        ("removed", &options.removed),
        ("directories", &options.directories),
    ] {
        for value in values {
            validate_recovery_path(field, value)?;
        }
    }
    let kept: BTreeSet<&String> = options.kept.iter().collect();
    if options.removed.iter().any(|path| kept.contains(path)) {
        return Err(recovery_options_error(
            "恢复选项 kept 与 removed 不得重叠".to_string(),
        ));
    }
    Ok(())
}

fn load_recovery_options(dir: &Path) -> Result<Option<RecoveryOptions>> {
    let path = recovery_options_path(dir);
    let metadata = match std::fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(recovery_options_error(format!(
                "无法观测恢复选项 {}: {}",
                path.display(),
                error
            )))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(recovery_options_error(format!(
            "恢复选项不是普通文件: {}",
            path.display()
        )));
    }
    let value = read_json_file(&path)
        .map_err(|error| recovery_options_error(format!("恢复选项不可读: {}", error.message)))?;
    if !crate::xpkg::spec_supported(value["spec"].as_str().unwrap_or(""))
        || value["type"] != "recovery-options"
    {
        return Err(recovery_options_error(format!(
            "恢复选项 spec/type 不符: {}",
            path.display()
        )));
    }
    let mut typed = value.clone();
    if let Some(object) = typed.as_object_mut() {
        object.remove("spec");
        object.remove("type");
    }
    let options: RecoveryOptions = serde_json::from_value(typed).map_err(|error| {
        recovery_options_error(format!("恢复选项损坏 {}: {}", path.display(), error))
    })?;
    validate_recovery_options(&options)?;
    Ok(Some(options))
}

fn recovery_result_outputs(extra: Option<&Value>, options: Option<&RecoveryOptions>) -> Value {
    let mut outputs = extra.cloned().unwrap_or_else(|| json!({}));
    if let Some(options) = options {
        if let Some(object) = outputs.as_object_mut() {
            object.insert("kept".to_string(), json!(options.kept));
            object.insert(
                "allow_breaking_deps".to_string(),
                json!(options.allow_breaking_deps),
            );
            if options.caller == "cli" {
                object.insert("removed".to_string(), json!(options.removed));
            }
        }
    }
    outputs
}

fn operation_is_remove(dir: &Path) -> bool {
    let plan_command = read_json_file(&dir.join("plan.json"))
        .ok()
        .and_then(|value| value["command"].as_str().map(str::to_string));
    if plan_command.as_deref() == Some("remove") {
        return true;
    }
    read_json_file(&dir.join("operation.json"))
        .ok()
        .and_then(|value| value["kind"].as_str().map(str::to_string))
        .as_deref()
        == Some("remove")
}

pub struct Transaction {
    dir: PathBuf,
    meta: TxMeta,
    extra_outputs: Option<Value>,
    sync: crate::atomic_fs::DirectorySync,
}

fn save_catalog_snapshot(
    dir: &Path,
    name: &str,
    db: &StateDb,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let source = db.dir.join("environments.json");
    let target = dir.join(name);
    if source.is_file() {
        crate::action::copy_json_atomic_with_sync(&source, &target, Some(sync))?;
    } else if target.exists() {
        crate::atomic_fs::remove_file_synced(&target)?;
    }
    Ok(())
}

fn save_revision_snapshot(
    dir: &Path,
    db: &StateDb,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let source = db.dir.join("state-revision");
    let target = dir.join("state-revision.before");
    if source.is_file() {
        crate::action::copy_json_atomic_with_sync(&source, &target, Some(sync))?;
    } else if target.exists() {
        crate::atomic_fs::remove_file_synced(&target)?;
    }
    Ok(())
}

fn restore_revision_snapshot(
    dir: &Path,
    db: &StateDb,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let source = dir.join("state-revision.before");
    let target = db.dir.join("state-revision");
    if source.is_file() {
        crate::action::copy_json_atomic_with_sync(&source, &target, Some(sync))?;
    } else if target.exists() {
        crate::atomic_fs::remove_file_synced(&target)?;
    }
    Ok(())
}

fn restore_catalog_snapshot(
    dir: &Path,
    db: &StateDb,
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let source = dir.join("environments.before.json");
    let target = db.dir.join("environments.json");
    if source.is_file() {
        crate::action::copy_json_atomic_with_sync(&source, &target, Some(sync))?;
    } else if target.exists() {
        crate::atomic_fs::remove_file_synced(&target)?;
    }
    Ok(())
}

fn state_operations_dir(root: &Path, prefix: &str) -> PathBuf {
    if root == Path::new("/") {
        root.join(prefix.trim_start_matches('/'))
            .join(".xpn")
            .join("operations")
    } else {
        StateDb::at(root).dir.join("operations")
    }
}

fn package_work_dir(
    transaction_id: &std::ffi::OsStr,
    name: &str,
    root: &Path,
    prefix: &str,
) -> PathBuf {
    state_operations_dir(root, prefix)
        .join(transaction_id)
        .join(name.replace(['/', ':', '#'], "/"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OverwriteRecord {
    path: PathBuf,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    backup_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    mode: u32,
    uid: u32,
    gid: u32,
    #[serde(default)]
    mtime: i64,
    /// 覆盖前目标是否已由 XPN 所有权记录/账本管理。未记账外部文件不纳入
    /// remove/undo 恢复范围（负责人决策 §2.3）。
    #[serde(default)]
    managed_before: bool,
}

fn overwrite_records_path(dir: &Path) -> PathBuf {
    dir.join("overwrites.json")
}

/// `backup_hashes` 中以 64 个 0 表示“该旧文件在 prepare 时已不存在，无需备份”。
/// 复用冻结 package-change.v4 的 backup_hashes 字段，不新增 Schema 字段。
const ABSENT_BACKUP_SENTINEL: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

fn load_overwrite_records(dir: &Path) -> Result<Vec<OverwriteRecord>> {
    let path = overwrite_records_path(dir);
    if !path.is_file() {
        return Ok(Vec::new());
    }
    let value = read_json_file(&path)?;
    serde_json::from_value(value)
        .map_err(|error| XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("覆盖恢复记录损坏 {}: {}", path.display(), error)))
}

fn save_overwrite_records(
    dir: &Path,
    records: &[OverwriteRecord],
    sync: &mut crate::atomic_fs::DirectorySync,
) -> Result<()> {
    let value = serde_json::to_value(records)
        .map_err(|error| XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("覆盖恢复记录序列化失败: {}", error)))?;
    crate::action::write_json_atomic_with_sync(&overwrite_records_path(dir), &value, Some(sync))
}

pub(crate) fn restore_overwrites_in(dir: &Path, root: &Path) -> Result<()> {
    restore_overwrites_filtered(dir, root, false)
}

fn restore_overwrites_filtered(dir: &Path, root: &Path, managed_only: bool) -> Result<()> {
    let records = load_overwrite_records(dir)?;
    let guard = PathGuard::new(root)?;
    let operation_dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    for record in &records {
        if managed_only && !record.managed_before {
            continue;
        }
        guard.check_target(&record.path.to_string_lossy())?;
        if record.kind != "file" {
            continue;
        }
        let backup = record
            .backup
            .as_ref()
            .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("覆盖备份缺失: {}", record.path.display())))?;
        if !backup.is_file() {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("覆盖备份文件不存在: {}", backup.display()));
        }
        let backup_canonical = std::fs::canonicalize(backup)
            .map_err(|error| XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("无法解析覆盖备份 {}: {}", backup.display(), error)))?;
        if !backup_canonical.starts_with(&operation_dir) {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("覆盖备份路径越界: {}", backup.display()));
        }
        if let Some(expected) = &record.backup_sha256 {
            let actual = crate::xpkg::sha256_file(backup)?;
            if actual != *expected {
                return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                    "覆盖备份摘要不符 {}: 期望 {}, 实际 {}",
                    backup.display(), expected, actual
                ));
            }
        }
    }
    for record in records.iter().rev() {
        if managed_only && !record.managed_before {
            continue;
        }
        let path = &record.path;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if meta.is_dir() {
                crate::atomic_fs::remove_dir_if_empty_synced_in(root, path).map_err(|error| {
                    XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                        "恢复覆盖对象前无法移除目录 {}: {}",
                        path.display(),
                        error.message
                    ))
                })?;
            } else {
                crate::atomic_fs::remove_file_synced_in(root, path).map_err(|error| {
                    XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("恢复覆盖对象前无法移除 {}: {}", path.display(), error))
                })?;
            }
        }
        if let Some(parent) = path.parent() {
            crate::atomic_fs::create_dir_all_synced_in(root, parent)?;
        }
        match record.kind.as_str() {
            "file" => {
                let backup = record
                    .backup
                    .as_ref()
                    .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("覆盖备份缺失: {}", path.display())))?;
                if !backup.is_file() {
                    return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("覆盖备份文件不存在: {}", backup.display()));
                }
                crate::atomic_fs::copy_file_synced_in(root, backup, path).map_err(|error| {
                    XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("恢复覆盖文件 {} 失败: {}", path.display(), error))
                })?;
                if let Some(expected) = &record.backup_sha256 {
                    let actual = crate::xpkg::sha256_file(path)?;
                    if actual != *expected {
                        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                            "恢复覆盖文件摘要不符 {}: 期望 {}, 实际 {}",
                            path.display(), expected, actual
                        ));
                    }
                }
                crate::atomic_fs::set_meta_in(
                    root,
                    path,
                    record.mode,
                    record.uid,
                    record.gid,
                    Some(record.mtime),
                )?;
            }
            "link" => {
                let target = record.target.as_deref().unwrap_or("");
                crate::atomic_fs::symlink_synced_in(root, path, target).map_err(|error| {
                    XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("恢复覆盖链接 {} 失败: {}", path.display(), error))
                })?;
            }
            "dir" => {
                crate::atomic_fs::create_dir_all_synced_in(root, path)?;
                crate::atomic_fs::set_meta_in(root, path, record.mode, record.uid, record.gid, None)?;
            }
            "absent" => {}
            other => return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("未知覆盖对象类型 {}: {}", other, path.display())),
        }
    }
    Ok(())
}

impl Transaction {
    pub fn id(&self) -> &str {
        self.dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("")
    }

    fn write_json(&mut self, path: &Path, value: &Value) -> Result<()> {
        crate::action::write_json_atomic_with_sync(path, value, Some(&mut self.sync))
    }

    pub(crate) fn sync_all(&mut self) -> Result<()> {
        self.sync.sync_all()
    }

    /// 记录被覆盖对象的原状，供事务回滚与 undo 恢复（IOD-006-R1/R4/R7）。
    pub fn record_overwrite(&mut self, path: &Path, managed_before: bool) -> Result<()> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let metadata = match std::fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                    "无法观察待覆盖对象 {}: {}",
                    path.display(),
                    error
                )))
            }
        };
        let mode = (metadata.permissions().mode() & 0o7777) as u32;
        let mut records = load_overwrite_records(&self.dir)?;
        let index = records.len();
        let kind;
        let mut backup = None;
        let mut backup_sha256 = None;
        let mut target = None;
        if metadata.file_type().is_symlink() {
            kind = "link".to_string();
            target = Some(
                std::fs::read_link(path)
                    .map_err(|error| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &error))?
                    .to_string_lossy()
                    .to_string(),
            );
        } else if metadata.is_file() {
            kind = "file".to_string();
            let backup_dir = self.dir.join("overwrites");
            crate::atomic_fs::create_dir_all_synced(&backup_dir)?;
            let file_name = path
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".to_string());
            let saved = backup_dir.join(format!("{}-{}", index, file_name));
            crate::atomic_fs::copy_file_synced(path, &saved).map_err(|error| {
                XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                    "备份被覆盖文件 {} 失败: {}",
                    path.display(),
                    error
                ))
            })?;
            backup_sha256 = Some(crate::xpkg::sha256_file(&saved)?);
            backup = Some(saved);
        } else if metadata.is_dir() {
            kind = "dir".to_string();
        } else {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "拒绝覆盖不支持的文件类型（仅 file/link/dir）: {}",
                path.display()
            ));
        }
        records.push(OverwriteRecord {
            path: path.to_path_buf(),
            kind,
            backup,
            backup_sha256,
            target,
            mode,
            uid: metadata.uid(),
            gid: metadata.gid(),
            mtime: metadata.mtime(),
            managed_before,
        });
        save_overwrite_records(&self.dir, &records, &mut self.sync)
    }

    /// 把门禁验签结果写入 operation.json：history 只能展示实际签名者身份，
    /// 不得使用介质自报字段。
    pub fn set_signature(&mut self, signature: &Value) -> Result<()> {
        let path = self.dir.join("operation.json");
        let mut operation = read_json_file(&path)?;
        operation["signature"] = signature.clone();
        operation["media_sha256"] = signature["media_sha256"].clone();
        operation["deployment_id"] = signature["deployment_id"].clone();
        self.write_json(&path, &operation)?;
        self.sync_all()
    }

    /// 记录本次操作实际生效的信任策略与显式 none 确认审计。使用 operation.v4
    /// 已允许的 `signature` 开放对象承载（不修改冻结 Schema）。
    pub fn set_trust_audit(&mut self, audit: &Value) -> Result<()> {
        let path = self.dir.join("operation.json");
        let mut operation = read_json_file(&path)?;
        let mut signature = match operation.get("signature") {
            Some(Value::Object(object)) => Value::Object(object.clone()),
            _ => json!({
                "spec": crate::xpkg::SPEC_VERSION,
                "type": "signature-verification",
            }),
        };
        if let Some(object) = signature.as_object_mut() {
            object.insert("trust".to_string(), audit.clone());
            object.insert(
                "policy".to_string(),
                audit["signature_policy"].clone(),
            );
        }
        operation["signature"] = signature;
        self.write_json(&path, &operation)?;
        self.sync_all()
    }

    pub fn begin(db: &StateDb, state: &State) -> Result<Transaction> {
        let mut sync = crate::atomic_fs::DirectorySync::new();
        let (id, history_seq) = new_operation_id(db, &mut sync)?;
        Transaction::begin_with_identity(db, state, &id, history_seq, sync)
    }

    pub fn begin_with_kind(db: &StateDb, state: &State, kind: &str) -> Result<Transaction> {
        let mut tx = Transaction::begin(db, state)?;
        let path = tx.dir.join("operation.json");
        let mut operation = read_json_file(&path)?;
        operation["kind"] = json!(kind);
        tx.write_json(&path, &operation)?;
        tx.sync_all()?;
        Ok(tx)
    }

    fn begin_with_identity(
        db: &StateDb,
        state: &State,
        id: &str,
        history_seq: u64,
        mut sync: crate::atomic_fs::DirectorySync,
    ) -> Result<Transaction> {
        let dir = db.dir.join("operations").join(id);
        crate::atomic_fs::create_dir_all_synced(&dir.join("packages"))?;
        save_revision_snapshot(&dir, db, &mut sync)?;
        crate::ownership::snapshot_index(&dir, db, &mut sync)?;
        if !dir.join("operation.json").is_file() {
            crate::action::write_json_atomic_with_sync(
                &dir.join("operation.json"),
                &json!({
                    "spec": crate::xpkg::SPEC_VERSION,
                    "type": "operation",
                    "operate_id": id,
                    "history_seq": history_seq,
                    "kind": "operation",
                    "status": "running",
                    "stage": "execute",
                    "pid": std::process::id(),
                }),
                Some(&mut sync),
            )?;
        } else {
            write_operation_stage(&dir, "execute", &mut sync)?;
        }
        let mut before_value = if db.has_state() {
            serde_json::to_value(state).unwrap()
        } else {
            db.empty_state_value()
        };
        before_value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        before_value["type"] = json!("installed-state");
        before_value["pending_operations"] = json!([]);
        if before_value["root"].is_null() {
            before_value["root"] = json!(db.install_root().to_string_lossy());
        }
        if before_value["updated_at"].is_null() {
            // D10：EmptyState 的 1970 仅用于进程内摘要输入，不写入持久 History/State；
            // state.before 使用本次业务已捕获的真实执行时间。
            before_value["updated_at"] = json!(crate::xpkg::now_utc_iso()?);
        }
        if before_value["next_history_seq"].as_u64().unwrap_or(0) == 0 {
            before_value["next_history_seq"] = json!(1);
        }
        crate::action::write_json_atomic_with_sync(
            &dir.join("state.before.json"),
            &before_value,
            Some(&mut sync),
        )?;
        save_catalog_snapshot(&dir, "environments.before.json", db, &mut sync)?;
        write_operation_status(&dir, "running", &mut sync)?;
        let mut tx = Transaction {
            dir,
            meta: TxMeta {
                status: "applying".to_string(),
                completed: Vec::new(),
                inflight: None,
            },
            extra_outputs: None,
            sync,
        };
        tx.save_meta()?;
        tx.sync_all()?;
        Ok(tx)
    }

    fn load(dir: PathBuf) -> Result<Transaction> {
        let path = dir.join("transaction.json");
        let value = read_json_file(&path)?;
        if !crate::xpkg::spec_supported(value["spec"].as_str().unwrap_or(""))
            || value["type"] != "transaction"
        {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("事务记录 spec/type 不符: {}", path.display()));
        }
        let object = value
            .as_object()
            .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("事务记录必须是对象: {}", path.display())))?;
        if let Some(field) = object.keys().find(|field| {
            !["spec", "type", "status", "completed", "inflight"].contains(&field.as_str())
        }) {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "事务记录包含未知字段 {}: {}",
                field,
                path.display()
            ));
        }
        let status = value["status"].as_str().unwrap_or("");
        if !["applying", "recovering", "committed", "recovered"].contains(&status) {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "事务记录 status 非法 {:?}: {}",
                status,
                path.display()
            ));
        }
        let completed = value["completed"].as_array().ok_or_else(|| {
            XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("事务记录 completed 必须是数组: {}", path.display()))
        })?;
        let unique: std::collections::BTreeSet<_> = completed
            .iter()
            .map(|value| {
                let id = value.as_str().ok_or_else(|| {
                    XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "transaction.completed 必须全部是非空字符串".to_string())
                })?;
                crate::identity::InstanceId::parse(id)?;
                Ok(id)
            })
            .collect::<Result<_>>()?;
        if unique.len() != completed.len() {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "事务记录 completed 包含重复实例: {}",
                path.display()
            ));
        }
        let mut typed = value.clone();
        let object = typed.as_object_mut().unwrap();
        object.remove("spec");
        object.remove("type");
        let meta: TxMeta = serde_json::from_value(typed)
            .map_err(|e| XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &e, format!("事务记录字段损坏 {}: {}", path.display(), e)))?;
        if let Some(id) = &meta.inflight {
            crate::identity::InstanceId::parse(id)?;
            if meta.completed.contains(id) {
                return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "transaction.inflight 不得同时出现在 completed".to_string());
            }
        }
        Ok(Transaction {
            dir,
            meta,
            extra_outputs: None,
            sync: crate::atomic_fs::DirectorySync::new(),
        })
    }

    /// 附加到 result.outputs 的持久化数据（remove 的 kept / allow_breaking_deps，
    /// undo 的 undo_of）。operation.v4 是封闭 Schema，不得写入 operation.json。
    pub fn set_extra_outputs(&mut self, value: Value) {
        self.extra_outputs = Some(value);
    }

    /// O0-01：在任何破坏性动作之前持久化 remove 恢复选项。
    pub fn set_remove_recovery_options(&mut self, options: &RecoveryOptions) -> Result<()> {
        let mut normalized = options.clone();
        normalized.targets.sort();
        normalized.targets.dedup();
        normalized.kept.sort();
        normalized.kept.dedup();
        normalized.removed.sort();
        normalized.removed.dedup();
        normalized.directories.sort();
        normalized.directories.dedup();
        validate_recovery_options(&normalized)?;
        let mut value = serde_json::to_value(&normalized).unwrap();
        value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        value["type"] = json!("recovery-options");
        self.write_json(&recovery_options_path(&self.dir), &value)?;
        self.sync_all()?;
        Ok(())
    }

    pub fn write_plan(&mut self, plan: &Value) -> Result<()> {
        let path = self.dir.join("plan.json");
        self.write_json(&path, plan)?;
        self.sync_all()
    }

    /// A-DEC-01：remove/undo 等无介质操作归档其关联来源操作 Contract 原始字节，
    /// 在 archive-manifest 记录 sha256/digest/引用；单合同同时写 input/contract.json。
    pub fn write_archive_manifest_with_contracts(
        &self,
        plan_digest: &str,
        contract_sources: &[(String, PathBuf)],
    ) -> Result<()> {
        let plan_path = self.dir.join("plan.json");
        let plan_sha256 = crate::xpkg::sha256_file(&plan_path)?;
        let input_dir = self.dir.join("input");
        let mut stored: BTreeMap<String, (String, Vec<u8>, String)> = BTreeMap::new();
        for (source_id, path) in contract_sources {
            if !path.is_file() {
                continue;
            }
            let raw = std::fs::read(path).map_err(|error| {
                crate::xpkg::coded_err(
                    "E_HISTORY_MATERIAL_CORRUPT",
                    "history",
                    Some("/input/contract.json"),
                    format!("无法读取来源 Contract 原始字节 {}: {}", path.display(), error),
                )
            })?;
            let contract_value = crate::json_io::parse_strict_json(&raw, "来源 Contract")
                .map_err(|error| {
                    crate::xpkg::coded_err(
                        "E_HISTORY_MATERIAL_CORRUPT",
                        "history",
                        Some("/input/contract.json"),
                        format!("来源 Contract 非法 {}: {}", path.display(), error),
                    )
                })?;
            let mut contract: crate::contract::Contract =
                serde_json::from_value(contract_value).map_err(|error| {
                    crate::xpkg::coded_err(
                        "E_HISTORY_MATERIAL_CORRUPT",
                        "history",
                        Some("/input/contract.json"),
                        format!("来源 Contract 非法 {}: {}", path.display(), error),
                    )
                })?;
            contract.validate().map_err(|error| {
                crate::xpkg::coded_err(
                    "E_HISTORY_MATERIAL_CORRUPT",
                    "history",
                    Some("/input/contract.json"),
                    format!("来源 Contract 校验失败 {}: {}", path.display(), error.message),
                )
            })?;
            let stored_digest = contract.digest.clone();
            contract.recompute_digest()?;
            if contract.digest != stored_digest {
                return Err(crate::xpkg::coded_err(
                    "E_HISTORY_MATERIAL_CORRUPT",
                    "history",
                    Some("/input/contract.json"),
                    format!("来源 Contract digest 与内容不符: {}", path.display()),
                ));
            }
            let sha = crate::xpkg::sha256_bytes(&raw);
            stored
                .entry(sha)
                .or_insert((source_id.clone(), raw, contract.digest));
        }
        let mut contracts_json = Vec::new();
        let mut materials_contracts = Vec::new();
        let mut single_contract: Option<(String, String, String, Vec<u8>)> = None;
        if !stored.is_empty() {
            crate::atomic_fs::create_dir_all_synced(&input_dir)?;
        }
        for (sha, (source_id, raw, digest)) in &stored {
            let relative = format!("input/contracts/{}.json", sha);
            let path = self.dir.join(&relative);
            if let Some(parent) = path.parent() {
                crate::atomic_fs::create_dir_all_synced(parent)?;
            }
            crate::atomic_fs::write_file_synced(&path, raw)?;
            contracts_json.push(json!({
                "contract_sha256": sha,
                "contract_digest": digest,
                "path": relative,
                "source_operate_id": source_id,
            }));
            materials_contracts.push(json!(relative));
            if stored.len() == 1 {
                single_contract = Some((sha.clone(), digest.clone(), "input/contract.json".to_string(), raw.clone()));
            }
        }
        if let Some((_, _, _, raw)) = &single_contract {
            crate::atomic_fs::write_file_synced(&input_dir.join("contract.json"), raw)?;
        }
        let mut materials = json!({
            "plan": "plan.json",
        });
        if let Some((sha, digest, relative, _)) = &single_contract {
            materials["contract"] = json!(relative);
            materials["contract_sha256"] = json!(sha);
            materials["contract_digest"] = json!(digest);
        } else if !materials_contracts.is_empty() {
            materials["contracts"] = json!(materials_contracts);
        }
        let mut manifest = json!({
            "spec": crate::xpkg::SPEC_VERSION,
            "type": "archive-manifest",
            "operate_id": self.id(),
            "plan_digest": plan_digest,
            "plan_sha256": plan_sha256,
            "media": null,
            "contracts": contracts_json,
            "materials": materials,
        });
        if let Some((sha, digest, _, _)) = &single_contract {
            manifest["contract_sha256"] = json!(sha);
            manifest["contract_digest"] = json!(digest);
        }
        crate::action::write_json_atomic(&self.dir.join("archive-manifest.json"), &manifest)
    }

    pub fn set_command(&mut self, command: &Value) -> Result<()> {
        let path = self.dir.join("operation.json");
        let mut operation = read_json_file(&path)?;
        operation["command"] = command.clone();
        operation["command_sha256"] = json!(crate::action::canonical_json_sha256(command));
        self.write_json(&path, &operation)?;
        self.sync_all()
    }

    fn save_meta(&mut self) -> Result<()> {
        let mut value = serde_json::to_value(&self.meta).unwrap();
        value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        value["type"] = json!("transaction");
        let path = self.dir.join("transaction.json");
        self.write_json(&path, &value)
    }

    fn write_committed_meta(&mut self) -> Result<()> {
        #[cfg(test)]
        if TEST_FAIL_COMMIT_META.with(|flag| flag.get()) {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "test injected committed meta failure".to_string());
        }
        let mut committed = self.meta.clone();
        committed.status = "committed".to_string();
        committed.inflight = None;
        let mut value = serde_json::to_value(&committed).unwrap();
        value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        value["type"] = json!("transaction");
        let path = self.dir.join("transaction.json");
        crate::action::write_json_atomic(&path, &value)?;
        self.meta = committed;
        Ok(())
    }

    fn recovery_path(&self, name: &str) -> PathBuf {
        self.dir
            .join("packages")
            .join(format!("{}.json", name.replace(['/', ':', '#'], "_")))
    }

    fn save_recovery(&mut self, recovery: &Recovery) -> Result<()> {
        validate_recovery_document(recovery)?;
        let mut value = serde_json::to_value(recovery).unwrap();
        value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        value["type"] = json!("package-change");
        let path = self.recovery_path(&recovery.instance_id);
        self.write_json(&path, &value)
    }

    fn recovery(&self, name: &str) -> Result<Recovery> {
        let path = self.recovery_path(name);
        let value = read_json_file(&path)?;
        if !crate::xpkg::spec_supported(value["spec"].as_str().unwrap_or(""))
            || value["type"] != "package-change"
        {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("package-change spec/type 不符: {}", path.display()));
        }
        let mut typed = value.clone();
        let object = typed.as_object_mut().unwrap();
        object.remove("spec");
        object.remove("type");
        let recovery: Recovery = serde_json::from_value(typed).map_err(|error| {
            XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("package-change 损坏 {}: {}", path.display(), error))
        })?;
        if recovery.instance_id != name {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("package-change 实例不符: {}", path.display()));
        }
        validate_recovery_document(&recovery)?;
        Ok(recovery)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn prepare(
        &mut self,
        db: &StateDb,
        name: &str,
        action: &str,
        new_strategy: &str,
        new_root: &Path,
        new_prefix: &str,
        new_files: Value,
    ) -> Result<()> {
        let state = db.load()?;
        let old_info = state.packages.get(name).cloned();
        let old_files = match &old_info {
            Some(_) => Some(db.files_db(name)?),
            None => None,
        };
        let mut backup_dir = None;
        let mut backup_hashes = BTreeMap::new();
        let mut old_deb = None;
        if let Some(info) = &old_info {
            let files = old_files.as_ref().unwrap();
            if info.strategy == "tar" {
                let old_root = PathBuf::from(files["root"].as_str().unwrap_or(""));
                let old_prefix = files["logical_prefix"]
                    .as_str()
                    .unwrap_or("")
                    .trim_start_matches('/');
                let dir =
                    package_work_dir(self.dir.file_name().unwrap(), name, &old_root, old_prefix);
                let backup = dir.join("backup");
                crate::atomic_fs::create_dir_all_synced(&backup)?;
                for rel in files["files"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(rel, _)| rel)
                {
                    let source = old_root.join(old_prefix).join(rel);
                    if source.is_file() {
                        let target = backup.join(rel);
                        crate::atomic_fs::copy_file_synced(&source, &target)?;
                        backup_hashes.insert(rel.clone(), crate::xpkg::sha256_file(&target)?);
                    } else {
                        backup_hashes.insert(rel.clone(), ABSENT_BACKUP_SENTINEL.to_string());
                    }
                }
                let hooks = db.hook_dir(&old_root.join(old_prefix), name)?;
                if hooks.is_dir() {
                    copy_tree(
                        &hooks,
                        &backup
                            .join(".xpn")
                            .join("hooks")
                            .join(name.replace(['/', ':', '#'], "/")),
                    )?;
                }
                backup_dir = Some(dir);
            } else {
                let cached = db.deb_path(name)?;
                if cached.is_file() {
                    let target = self
                        .dir
                        .join("packages")
                        .join(format!("{}.old.deb", name.replace(['/', ':', '#'], "_")));
                    crate::atomic_fs::copy_file_synced(&cached, &target)?;
                    old_deb = Some(target);
                }
                let old_root = PathBuf::from(files["root"].as_str().unwrap_or(""));
                let old_prefix = files["logical_prefix"]
                    .as_str()
                    .unwrap_or("")
                    .trim_start_matches('/');
                let hooks = db.deb_hook_dir(&old_root.join(old_prefix), name)?;
                if hooks.is_dir() && hooks.starts_with(&db.dir) {
                    let dir = package_work_dir(
                        self.dir.file_name().unwrap(),
                        name,
                        &old_root,
                        old_prefix,
                    );
                    let backup = dir.join("backup").join("hooks");
                    crate::atomic_fs::create_dir_all_synced(backup.parent().unwrap())?;
                    copy_tree(&hooks, &backup)?;
                    backup_dir = Some(dir);
                }
            }
        }
        self.save_recovery(&Recovery {
            instance_id: name.to_string(),
            provider: "package".into(),
            build_id: name.split('#').nth(1).unwrap_or("default").into(),
            action: action.to_string(),
            new_strategy: new_strategy.to_string(),
            new_root: new_root.to_path_buf(),
            new_prefix: new_prefix.to_string(),
            new_files,
            old_info,
            old_files,
            backup_dir,
            backup_hashes,
            old_deb,
            new_deb: None,
        })?;
        // 只有备份与恢复记录成功落盘后才标记 inflight；否则恢复时会出现
        // 无恢复记录的 inflight，导致事务无法恢复到可继续写入的状态。
        self.meta.inflight = Some(name.to_string());
        self.save_meta()?;
        self.sync_all()?;
        Ok(())
    }

    pub fn finish_package(&mut self, db: &StateDb, name: &str, final_files: Value) -> Result<()> {
        let mut recovery = self.recovery(name)?;
        recovery.new_files = final_files;
        if recovery.new_files["manager"].as_str() == Some("deb") {
            let cached = db.deb_path(name)?;
            if cached.is_file() {
                let target = self
                    .dir
                    .join("packages")
                    .join(format!("{}.new.deb", name.replace(['/', ':', '#'], "_")));
                crate::atomic_fs::copy_file_synced(&cached, &target)
                    .map_err(|e| XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &e, format!("无法保存 {} 的新 deb 操作档案: {}", name, e)))?;
                recovery.new_deb = Some(target);
            }
        }
        self.save_recovery(&recovery)?;
        self.meta.completed.push(name.to_string());
        self.meta.inflight = None;
        self.save_meta()?;
        self.sync_all()?;
        let _ = db;
        Ok(())
    }

    fn record_binding_changes(&mut self, before: &State, after: &State) -> Result<()> {
        for id in changed_binding_ids(before, after) {
            let value = json!({
                "spec": crate::xpkg::SPEC_VERSION, "type": "binding-change", "instance_id": id,
                "provider": "system", "old_binding": before.environment_bindings.get(&id),
                "new_binding": after.environment_bindings.get(&id),
            });
            let path = self
                .dir
                .join("bindings")
                .join(format!("{}.json", id.replace(['/', ':', '#'], "_")));
            self.write_json(&path, &value)?;
        }
        Ok(())
    }

    fn commit_inner(
        &mut self,
        state: &State,
        success: Option<(&Path, Value)>,
        db: &StateDb,
    ) -> Result<()> {
        let before = State::from_document(read_json_file(&self.dir.join("state.before.json"))?)?;
        self.record_binding_changes(&before, state)?;
        let mut after_value = serde_json::to_value(state).unwrap();
        after_value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        after_value["type"] = json!("installed-state");
        after_value["pending_operations"] = json!([]);
        let after_path = self.dir.join("state.after.json");
        self.write_json(&after_path, &after_value)?;
        if let Some((_, pointer)) = &success {
            let archived_pointer = self.dir.join("successful-install.after.json");
            self.write_json(&archived_pointer, pointer)?;
        }
        let result_status = if self.dir.join("result.json").is_file() {
            read_json_file(&self.dir.join("result.json"))?["status"]
                .as_str()
                .unwrap_or("success")
                .to_string()
        } else {
            "success".to_string()
        };
        let mut outputs = json!({
            "state_after": self.dir.join("state.after.json"),
            "sha256": crate::xpkg::sha256_file(&self.dir.join("state.after.json"))?,
            "install_pointer": success.as_ref().map(|(path, _)| path),
        });
        if let (Some(extra), Some(object)) = (self.extra_outputs.clone(), outputs.as_object_mut()) {
            if let Some(extra) = extra.as_object() {
                for (key, value) in extra {
                    object.insert(key.clone(), value.clone());
                }
            }
        }
        // D-UR-01/02/09/T-DEC-02：新链 committed 节点写入 action_chain 元数据；旧历史缺少该标记必须拒绝。
        {
            let plan_value = read_json_file(&self.dir.join("plan.json")).ok();
            let operation_value = read_json_file(&self.dir.join("operation.json")).ok();
            let command = plan_value
                .as_ref()
                .and_then(|value| value["command"].as_str())
                .or_else(|| operation_value.as_ref().and_then(|value| value["kind"].as_str()))
                .unwrap_or("");
            let packages_changed = before.packages != state.packages;
            let bindings_changed = before.environment_bindings != state.environment_bindings;
            let binding_instance_ids: Vec<String> = before
                .environment_bindings
                .keys()
                .chain(state.environment_bindings.keys())
                .filter(|id| {
                    before.environment_bindings.get(*id) != state.environment_bindings.get(*id)
                })
                .cloned()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            let metadata_changed = before.release != state.release
                || before.profile != state.profile
                || before.baseline != state.baseline
                || before.strategy_history != state.strategy_history;
            let completed_nonempty = !self.meta.completed.is_empty();
            let files_changed = completed_nonempty
                && matches!(command, "install" | "remove" | "undo");
            let mut effect_kinds: Vec<String> = Vec::new();
            if packages_changed {
                effect_kinds.push("packages".to_string());
            }
            if files_changed {
                effect_kinds.push("files".to_string());
            }
            if bindings_changed {
                effect_kinds.push("bindings".to_string());
            }
            let has_effect = packages_changed || files_changed || bindings_changed;
            let metadata_only = !has_effect && metadata_changed && command != "undo";
            let lightweight_noop = !has_effect && !metadata_changed;
            let node_type = if lightweight_noop && command != "undo" {
                "NOOP"
            } else {
                match command {
                    "undo" => "UNDO",
                    "remove" => "REMOVE",
                    "install" => "INSTALL",
                    "noop" => "NOOP",
                    other => other,
                }
            };
            let sequence = operation_value
                .as_ref()
                .and_then(|value| value["history_seq"].as_u64())
                .unwrap_or(0);
            let defaults = json!({
                "node_type": node_type,
                "command": command,
                "history_seq": sequence,
                "has_effect": has_effect,
                "effect_kinds": effect_kinds,
                "metadata_only": metadata_only,
                "lightweight_noop": lightweight_noop,
                "binding_instance_ids": binding_instance_ids,
                "effective_instance_ids": self.meta.completed.clone(),
                "state_before_sha256": crate::xpkg::sha256_file(&self.dir.join("state.before.json"))?,
                "state_after_sha256": crate::xpkg::sha256_file(&self.dir.join("state.after.json"))?,
            });
            let mut action_chain = outputs
                .get("action_chain")
                .filter(|value| value.is_object())
                .cloned()
                .unwrap_or_else(|| json!({}));
            if let (Some(target), Some(defaults)) =
                (action_chain.as_object_mut(), defaults.as_object())
            {
                for (key, value) in defaults {
                    if !target.contains_key(key) {
                        target.insert(key.clone(), value.clone());
                    }
                }
                if !target.contains_key("undo_of") {
                    if let Some(undo_of) = outputs.get("undo_of").cloned() {
                        target.insert("undo_of".to_string(), undo_of);
                    }
                }
            }
            if let Some(object) = outputs.as_object_mut() {
                object.insert("action_chain".to_string(), action_chain);
            }
        }
        write_operation_result(
            &self.dir,
            &result_status,
            "finished",
            outputs,
            Value::Null,
            "not_needed",
            &mut self.sync,
        )?;
        write_operation_stage(&self.dir, "finished", &mut self.sync)?;
        write_operation_status(&self.dir, "succeeded", &mut self.sync)?;
        let current = db.revision()?;
        let next = state.generation;
        if next != current && Some(next) != current.checked_add(1) {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "state generation 与当前 revision 不连续: {} -> {}",
                current, next
            ));
        }
        db.set_revision(next)?;
        self.sync_all()?;
        self.write_committed_meta()?;
        if let Some((path, pointer)) = success {
            if let Err(error) = crate::action::write_json_atomic(path, &pointer) {
                match self.finalize_committed(db) {
                    Ok(()) => crate::info!(
                        "  警告: 成功指针写入失败，已按已提交状态重试补发: {}",
                        error
                    ),
                    Err(retry) => crate::info!(
                        "  警告: 事务已提交，但成功指针补发未完成: {}; {}",
                        error,
                        retry
                    ),
                }
            }
        }
        if let Err(error) = self.cleanup_staging() {
            crate::info!("  警告: 事务已提交，但暂存清理失败: {}", error);
        }
        Ok(())
    }

    fn finalize_committed(&self, db: &StateDb) -> Result<()> {
        let mut expected = State::from_document(read_json_file(&self.dir.join("state.after.json"))?)?;
        let mut actual = db.load()?;
        // D05：pending_operations 是 deprecated 占位，旧非空数组只读忽略；
        // 一致性比较不把旧 stale 数组当作业务状态差异。
        let stale_pending = !actual.pending_operations.is_empty();
        expected.pending_operations.clear();
        actual.pending_operations.clear();
        if actual != expected || db.revision()? != expected.generation {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "已提交事务的状态或 revision 不一致: {}",
                self.dir.display()
            ));
        }
        if stale_pending {
            // 旧 State 的 stale pending 数组在成功写回时规范化为 []（D05）；
            // 规范化后 installed.json 字节应与已提交 state.after.json 一致。
            db.save(&actual)?;
        }
        let archived = self.dir.join("successful-install.after.json");
        if archived.is_file() {
            let pointer = read_json_file(&archived)?;
            if pointer["operate_id"].as_str() != Some(self.id())
                || pointer["output"]["installed"].as_str()
                    != Some(db.dir.join("installed.json").to_string_lossy().as_ref())
                || pointer["output"]["sha256"].as_str()
                    != Some(crate::xpkg::sha256_file(&db.dir.join("installed.json"))?.as_str())
            {
                return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "成功指针归档与已提交状态不符");
            }
            let target = db.dir.join("successful-install.json");
            if target.is_file() {
                let existing = read_json_file(&target)?;
                crate::action::validate_pointer_value(&existing)?;
                if existing["output"]["installed"].as_str()
                    != Some(db.dir.join("installed.json").to_string_lossy().as_ref())
                {
                    return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "成功指针记录的安装根已迁移");
                }
                let operation_path = existing["operation"]
                    .as_str()
                    .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "既有成功指针缺少 operation".to_string()))?;
                let operation = read_json_file(Path::new(operation_path))?;
                for field in ["spec", "operate_id", "status", "stage"] {
                    if existing["record"][field] != operation[field] {
                        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "成功指针与磁盘 operation 的身份、状态或阶段不一致");
                    }
                }
                let old_state = Path::new(operation_path)
                    .parent()
                    .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "成功指针 operation 缺少目录".to_string()))?
                    .join("state.after.json");
                if old_state.is_file()
                    && existing["output"]["sha256"].as_str()
                        != Some(crate::xpkg::sha256_file(&old_state)?.as_str())
                {
                    return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "成功指针的输出摘要不符");
                }
                if existing != pointer {
                    let old_sequence = operation["history_seq"]
                        .as_u64()
                        .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "既有 operation 缺少 history_seq".to_string()))?;
                    let current_sequence = read_json_file(&self.dir.join("operation.json"))?
                        ["history_seq"]
                        .as_u64()
                        .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "当前 operation 缺少 history_seq".to_string()))?;
                    if old_sequence >= current_sequence {
                        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "成功指针指向的操作不早于当前提交，拒绝覆盖");
                    }
                }
            }
            if !target.is_file() || read_json_file(&target)? != pointer {
                crate::action::write_json_atomic(&target, &pointer)?;
            }
        }
        Ok(())
    }

    fn commit_internal(
        mut self,
        state: &State,
        db: &StateDb,
        success: Option<(&Path, Value)>,
    ) -> Result<()> {
        let result = save_catalog_snapshot(&self.dir, "environments.after.json", db, &mut self.sync)
            .and_then(|_| self.commit_inner(state, success, db));
        match result {
            Ok(()) => Ok(()),
            Err(error) => {
                let dir = self.dir.clone();
                match Transaction::load(dir) {
                    Ok(loaded) if loaded.meta.status == "committed" => match loaded.recover(db) {
                        Ok(()) => {
                            crate::info!(
                                "  警告: 提交标记持久化返回错误，但磁盘事务已提交，按已提交状态继续: {}",
                                error
                            );
                            Ok(())
                        }
                        Err(recovery) => crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("{};{}", error, recovery)),
                    },
                    Ok(loaded) => match loaded.recover(db) {
                        Ok(()) => Err(error),
                        Err(recovery) => crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("{};{}", error, recovery)),
                    },
                    Err(load_error) => match self.recover(db) {
                        Ok(()) => Err(error),
                        Err(recovery) => crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                            "{};事务记录重载失败: {};{}",
                            error, load_error, recovery
                        )),
                    },
                }
            }
        }
    }

    pub fn commit(self, state: &State, db: &StateDb) -> Result<()> {
        self.commit_internal(state, db, None)
    }

    pub fn commit_with_success(
        self,
        state: &State,
        db: &StateDb,
        pointer_path: &Path,
        pointer: Value,
    ) -> Result<()> {
        self.commit_internal(state, db, Some((pointer_path, pointer)))
    }

    fn cleanup_staging(&self) -> Result<()> {
        let mut errors = Vec::new();
        for path in recovery_names(&self.dir) {
            let value = read_json_file(&path)?;
            let instance_id = value["instance_id"].as_str().ok_or_else(|| {
                XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("恢复记录缺少 instance_id: {}", path.display()))
            })?;
            let recovery = self.recovery(instance_id)?;
            {
                let work_dir = package_work_dir(
                    self.dir.file_name().unwrap(),
                    &recovery.instance_id,
                    &recovery.new_root,
                    &recovery.new_prefix,
                );
                if let Err(error) =
                    crate::atomic_fs::remove_dir_all_synced(&work_dir.join("staging"))
                {
                    errors.push(format!("{}: {}", work_dir.join("staging").display(), error));
                }
                let operations_root =
                    state_operations_dir(&recovery.new_root, &recovery.new_prefix);
                let mut current = Some(work_dir.as_path());
                while let Some(path) = current {
                    if path == operations_root || !path.starts_with(&operations_root) {
                        break;
                    }
                    if let Err(error) = crate::atomic_fs::remove_dir_if_empty_synced(path) {
                        errors.push(format!("{}: {}", path.display(), error));
                    }
                    current = path.parent();
                }
                let operation_dir = operations_root.join(self.dir.file_name().unwrap());
                if let Err(error) = crate::atomic_fs::remove_dir_if_empty_synced(&operation_dir) {
                    errors.push(format!("{}: {}", operation_dir.display(), error));
                }
            }
        }
        if let Err(error) =
            crate::atomic_fs::remove_dir_all_synced(&self.dir.join("staging"))
        {
            errors.push(format!("{}: {}", self.dir.join("staging").display(), error));
        }
        if errors.is_empty() {
            Ok(())
        } else {
            crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("暂存清理失败: {}", errors.join("; ")))
        }
    }

    pub fn recover(mut self, db: &StateDb) -> Result<()> {
        if self.meta.status == "committed" {
            crate::atomic_fs::fsync_dir(&self.dir)?;
            self.sync_all()?;
            if operation_dirs(db).last() == Some(&self.dir) {
                self.finalize_committed(db)?;
                let plan_path = self.dir.join("plan.json");
                if plan_path.is_file() {
                    let plan_value = read_json_file(&plan_path)?;
                    if plan_value["command"] == "install" {
                        let plan: crate::deployment_plan::Plan =
                            serde_json::from_value(plan_value)
                                .map_err(|error| XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("恢复计划 {} 解析失败: {}", plan_path.display(), error)))?;
                        let scope: BTreeSet<String> = plan
                            .actions
                            .iter()
                            .map(|action| action.instance_id.clone())
                            .collect();
                        for warning in crate::apply::final_verification_warnings(
                            db,
                            db.install_root(),
                            &scope,
                            self.id(),
                        ) {
                            crate::info!("  警告: {}", warning);
                        }
                    }
                }
            }
            if let Err(error) = self.cleanup_staging() {
                crate::info!("  警告: 已提交事务暂存清理失败: {}", error);
            }
            return Ok(());
        }
        if self.meta.status == "recovered" {
            self.sync_all()?;
            let recovery_options = if operation_is_remove(&self.dir) {
                Some(load_recovery_options(&self.dir)?.ok_or_else(|| {
                    recovery_options_error("remove 事务缺少 recovery-options.json".to_string())
                })?)
            } else {
                load_recovery_options(&self.dir)?
            };
            // recovered 标记已持久化，但上次恢复末尾写 operation/result 可能失败；
            // 下次持锁命令补写为 recovered，避免事务/结果档案永久不一致。
            let operation_path = self.dir.join("operation.json");
            let result_path = self.dir.join("result.json");
            let operation_recovered = read_json_file(&operation_path)
                .ok()
                .is_some_and(|value| value["status"].as_str() == Some("recovered"));
            let result_recovered = read_json_file(&result_path)
                .ok()
                .is_some_and(|value| value["status"].as_str() == Some("recovered"));
            if !operation_recovered || !result_recovered {
                write_operation_status(&self.dir, "recovered", &mut self.sync)?;
                write_operation_result(
                    &self.dir,
                    "recovered",
                    "execute",
                    recovery_result_outputs(self.extra_outputs.as_ref(), recovery_options.as_ref()),
                    crate::action::structured_error(
                        "operation_recovered",
                        "transaction_failed",
                        "操作执行失败,已恢复到事务前状态",
                    ),
                    "completed",
                    &mut self.sync,
                )?;
                self.sync_all()?;
            }
            if let Err(error) = self.cleanup_staging() {
                crate::info!("  警告: 已恢复事务暂存清理失败: {}", error);
            }
            return Ok(());
        }
        let mut names = self.meta.completed.clone();
        if let Some(inflight) = &self.meta.inflight {
            names.push(inflight.clone());
        }
        names.reverse();
        // D07/D10：在修改事务状态或恢复任何文件前，严格校验实际消费的
        // state.before、全部恢复文档及备份；失败保留事务/状态/恢复现场不变。
        let before_path = self.dir.join("state.before.json");
        let before_value = read_json_file(&before_path).map_err(|error| {
            crate::xpkg::coded_err(
                "E_RECOVERY_SNAPSHOT_INVALID",
                "recovery",
                Some("/state.before.json"),
                format!("恢复快照 state.before.json 不可读: {}", error),
            )
        })?;
        let before = State::from_document(before_value).map_err(|error| {
            crate::xpkg::coded_err(
                "E_RECOVERY_SNAPSHOT_INVALID",
                "recovery",
                Some("/state.before.json"),
                format!("恢复快照 state.before.json 非法: {}", error),
            )
        })?;
        for name in &names {
            let recovery = self.recovery(name).map_err(|error| {
                crate::xpkg::coded_err(
                    "E_RECOVERY_SNAPSHOT_INVALID",
                    "recovery",
                    Some(&format!("/recovery/{}", name)),
                    format!("恢复文档无效: {}", error),
                )
            })?;
            validate_recovery(&recovery).map_err(|error| {
                crate::xpkg::coded_err(
                    "E_RECOVERY_SNAPSHOT_INVALID",
                    "recovery",
                    Some(&format!("/recovery/{}", name)),
                    format!("恢复备份预校验失败: {}", error),
                )
            })?;
        }
        let recovery_options = if operation_is_remove(&self.dir) {
            Some(load_recovery_options(&self.dir)?.ok_or_else(|| {
                recovery_options_error("remove 事务缺少 recovery-options.json".to_string())
            })?)
        } else {
            load_recovery_options(&self.dir)?
        };
        let kept: BTreeSet<String> = recovery_options
            .as_ref()
            .map(|options| options.kept.iter().cloned().collect())
            .unwrap_or_default();
        self.meta.status = "recovering".to_string();
        self.save_meta()?;
        let mut errors = Vec::new();
        for name in names {
            let recovery = self.recovery(&name)?;
            if let Err(error) = recover_package(db, &recovery, &kept) {
                errors.push(format!("{}: {}", name, error));
            }
        }
        if !errors.is_empty() {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "事务恢复失败,备份保留在 {}:\n{}",
                self.dir.display(),
                errors.join("\n")
            ));
        }
        restore_overwrites_in(&self.dir, db.install_root())?;
        // 业务状态可以回退；防回滚安全高水位不可以（AD-036/PD-005）。
        // D07：当前 State 损坏但 before 合法时仍允许依据 before 恢复。
        let mut restored = db.load().unwrap_or_default();
        restored.restore_business_from(&before);
        restored.updated_at = before.updated_at.clone();
        let empty_root_rollback = !self.dir.join("state-revision.before").is_file()
            && before.generation == 0
            && before.packages.is_empty()
            && before.environment_bindings.is_empty();
        restore_revision_snapshot(&self.dir, db, &mut self.sync)?;
        if empty_root_rollback {
            // D10：空根回滚恢复为无 installed.json，不落盘 1970 占位 State。
            let state_file = db.dir.join("installed.json");
            if state_file.is_file() {
                crate::atomic_fs::remove_file_synced(&state_file)?;
            }
        } else {
            db.stamp_recovered_state(&mut restored)?;
            crate::persistence::save_state(db, &restored)?;
        }
        restore_catalog_snapshot(&self.dir, db, &mut self.sync)?;
        if !crate::ownership::restore_index_snapshot(&self.dir, db, &mut self.sync)? {
            return Err(crate::xpkg::coded_err(
                "E_OWNERSHIP_INDEX_MISSING",
                "state",
                Some("/files/index.json"),
                "事务缺少 ownership index 快照；按 D-UR-06 fail-closed，拒绝静默重建"
                    .to_string(),
            ));
        }
        self.sync_all()?;
        self.meta.status = "recovered".to_string();
        self.save_meta()?;
        self.sync_all()?;
        write_operation_status(&self.dir, "recovered", &mut self.sync)?;
        write_operation_result(
            &self.dir,
            "recovered",
            "execute",
            recovery_result_outputs(self.extra_outputs.as_ref(), recovery_options.as_ref()),
            crate::action::structured_error(
                "operation_recovered",
                "transaction_failed",
                "操作执行失败,已恢复到事务前状态",
            ),
            "completed",
            &mut self.sync,
        )?;
        self.sync_all()?;
        if let Err(error) = self.cleanup_staging() {
            crate::info!("  警告: 已恢复事务暂存清理失败: {}", error);
        }
        Ok(())
    }
}

fn copy_tree(source: &Path, target: &Path) -> Result<()> {
    crate::atomic_fs::create_dir_all_synced(target)?;
    for entry in walkdir::WalkDir::new(source) {
        let entry = entry.map_err(|e| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &e))?;
        if entry.file_type().is_file() {
            let rel = entry.path().strip_prefix(source).unwrap();
            let destination = target.join(rel);
            crate::atomic_fs::copy_file_synced(entry.path(), &destination)?;
        }
    }
    crate::atomic_fs::sync_dir_tree(target)?;
    Ok(())
}

fn deb_name(instance_id: &str) -> String {
    crate::deb::deb_name_for_instance(instance_id)
}
fn remove_payload(
    db: &StateDb,
    name: &str,
    root: &Path,
    prefix: &str,
    files: &Value,
    kept: &BTreeSet<String>,
) -> Result<()> {
    let guard = PathGuard::new(root)?;
    let prefix = prefix.trim_start_matches('/');
    let ownership_index = crate::ownership::load_index_file(db)?;
    let removed: Vec<String> = files["files"]
        .as_object()
        .into_iter()
        .flatten()
        .chain(files["links"].as_object().into_iter().flatten())
        .map(|(rel, _)| rel.clone())
        .collect();
    for rel in &removed {
        let candidate = root.join(prefix).join(rel);
        let candidate_text = candidate.to_string_lossy().to_string();
        if std::fs::symlink_metadata(&candidate).is_err() || kept.contains(&candidate_text) {
            continue;
        }
        if let Some(index) = &ownership_index {
            let owners = crate::ownership::entry_owners(index, &candidate_text);
            if !owners.is_empty()
                && (!owners.iter().any(|owner| owner == name) || owners.len() > 1)
            {
                // 其他包当前拥有该路径或共享引用仍存在：回滚/undo 不得误删/重写。
                continue;
            }
        }
        let path = guard.check_removal(&candidate.to_string_lossy())?;
        crate::atomic_fs::remove_file_synced_in(root, &path)?;
    }
    let candidate = StateDb::at(root).hook_dir(&root.join(prefix), name)?;
    if std::fs::symlink_metadata(&candidate).is_ok() {
        let hooks = guard.check_removal(&candidate.to_string_lossy())?;
        crate::atomic_fs::remove_dir_all_synced(&hooks)?;
    }
    let mut directories: Vec<String> = files["directories"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|directory| directory["path"].as_str().map(str::to_string))
        .filter(|relative| relative != "/")
        .collect();
    directories.sort_by_key(|relative| std::cmp::Reverse(relative.matches('/').count()));
    for relative in directories {
        let candidate = root.join(prefix).join(relative);
        if std::fs::symlink_metadata(&candidate).is_err() {
            continue;
        }
        let candidate_text = candidate.to_string_lossy().to_string();
        if let Some(index) = &ownership_index {
            let owners = crate::ownership::entry_owners(index, &candidate_text);
            if !owners.is_empty()
                && (!owners.iter().any(|owner| owner == name) || owners.len() > 1)
            {
                continue;
            }
        }
        let path = guard.check_removal(&candidate.to_string_lossy())?;
        crate::atomic_fs::remove_dir_if_empty_synced_in(root, &path)
            .map_err(|error| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("无法移除目录 {}: {}", path.display(), error.message)))?;
    }
    crate::xpkg::prune_empty_prefix_metadata(root, prefix)?;
    Ok(())
}

fn validate_recovery(recovery: &Recovery) -> Result<()> {
    let info = match &recovery.old_info {
        Some(info) => info,
        None => return Ok(()),
    };
    if info.strategy == "deb" {
        let old_deb = recovery
            .old_deb
            .as_ref()
            .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("缺少 {} 的旧 deb 恢复副本", recovery.instance_id)))?;
        if !old_deb.is_file() {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "{} 的旧 deb 恢复副本不存在: {}",
                recovery.instance_id,
                old_deb.display()
            ));
        }
        return Ok(());
    }
    let old_files = recovery.old_files.as_ref().ok_or_else(|| {
        XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("{} 缺少 tar 恢复旧文件账记录", recovery.instance_id))
    })?;
    let backup_dir = recovery
        .backup_dir
        .as_ref()
        .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("{} 缺少 tar 恢复目录记录", recovery.instance_id)))?;
    let backup = backup_dir.join("backup");
    if !backup.is_dir() {
        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
            "{} 的 tar 备份目录不存在: {}",
            recovery.instance_id,
            backup.display()
        ));
    }
    for (rel, _) in old_files["files"].as_object().into_iter().flatten() {
        if recovery
            .backup_hashes
            .get(rel)
            .is_some_and(|hash| hash == ABSENT_BACKUP_SENTINEL)
        {
            // prepare 时该旧文件已外部缺失：备份记录标记为 absent，不做文件备份校验。
            continue;
        }
        let source = backup.join(rel);
        if !source.is_file() {
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "{} 的备份文件不存在: {}",
                recovery.instance_id,
                source.display()
            ));
        }
        if let Some(want) = recovery.backup_hashes.get(rel) {
            if crate::xpkg::sha256_file(&source)? != *want {
                return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                    "{} 的备份文件哈希不符: {}",
                    recovery.instance_id,
                    source.display()
                ));
            }
        }
    }
    Ok(())
}

fn recover_package(db: &StateDb, recovery: &Recovery, kept: &BTreeSet<String>) -> Result<()> {
    if recovery.new_strategy == "deb" {
        // dpkg 会跟随符号链接父目录；删除/安装前必须逐路径证明仍在根内。
        let guard = PathGuard::new(&recovery.new_root)?;
        // undo remove 时包已不在 dpkg 数据库；查询失败不代表路径不安全，
        // 此时没有可删除对象，跳过删除侧校验。
        if let Ok(paths) =
            crate::deb::list_deb_paths(&deb_name(&recovery.instance_id), &recovery.new_root)
        {
            for path in paths {
                if path == recovery.new_root || path == recovery.new_root.join(".") {
                    continue;
                }
                if std::fs::symlink_metadata(&path).is_ok() {
                    guard.check_removal(&path.to_string_lossy())?;
                }
            }
        }
        // OPT-S-003：恢复时新 deb 卸载失败必须阻止事务进入 recovered；
        // dpkg-query 显式确认卸载结果，不依赖 stderr 子串。
        let new_deb_name = deb_name(&recovery.instance_id);
        crate::deb::remove_deb(
            &new_deb_name,
            true,
            &recovery.new_root,
            false,
        )?;
        if let Some(status) = crate::deb::query_deb_status(&new_deb_name, &recovery.new_root)? {
            if status.is_installed() {
                return crate::xpkg::err_categorized(
                    "E_TRANSACTION_FAILED",
                    "transaction",
                    format!(
                        "恢复时新 deb 仍处于安装状态 {}: {} ({})",
                        new_deb_name, status.status, status.version
                    ),
                );
            }
        }
        crate::atomic_fs::sync_filesystem(&recovery.new_root)?;
    } else {
        remove_payload(
            db,
            &recovery.instance_id,
            &recovery.new_root,
            &recovery.new_prefix,
            &recovery.new_files,
            kept,
        )?;
    }
    let new_hooks = db.deb_hook_dir(
        &recovery
            .new_root
            .join(recovery.new_prefix.trim_start_matches('/')),
        &recovery.instance_id,
    )?;
    if new_hooks.starts_with(&db.dir) {
        crate::atomic_fs::remove_dir_all_synced(&new_hooks)?;
    }
    match &recovery.old_info {
        None => {
            crate::persistence::remove_ledger(db, &recovery.instance_id)?;
            crate::atomic_fs::remove_file_synced(&db.deb_path(&recovery.instance_id)?)?;
        }
        Some(info) => {
            let old_files = recovery.old_files.as_ref().unwrap();
            if info.strategy == "tar" {
                let root = PathBuf::from(old_files["root"].as_str().unwrap_or(""));
                let prefix = old_files["logical_prefix"]
                    .as_str()
                    .unwrap_or("")
                    .trim_start_matches('/');
                let guard = PathGuard::new(&root)?;
                let backup = recovery.backup_dir.as_ref().unwrap().join("backup");
                let ownership_index = crate::ownership::load_index_file(db)?;
                for rel in old_files["files"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(rel, _)| rel)
                {
                    if recovery
                        .backup_hashes
                        .get(rel)
                        .is_some_and(|hash| hash == ABSENT_BACKUP_SENTINEL)
                    {
                        // 操作开始前旧文件已缺失：恢复到“缺失”状态，不重建文件。
                        continue;
                    }
                    let source = backup.join(rel);
                    if !source.is_file() {
                        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("备份文件不存在: {}", source.display()));
                    }
                    let target =
                        guard.check_target(&root.join(prefix).join(rel).to_string_lossy())?;
                    let target_text = target.to_string_lossy().to_string();
                    if kept.contains(&target_text) {
                        // 卸载时保留的用户修改/共享对象：撤销不得覆盖。
                        continue;
                    }
                    if let Some(index) = &ownership_index {
                        let owners = crate::ownership::entry_owners(index, &target_text);
                        if !owners.is_empty()
                            && !owners.iter().any(|owner| owner == &recovery.instance_id)
                        {
                            // IOD-010-R2：撤销旧包 remove 不重新占有当前其他 owner 的文件。
                            continue;
                        }
                    }
                    if old_files["conffiles"].get(rel).is_some() && target.is_file() {
                        // undo remove/upgrade 不覆盖用户保留的 conffile。
                        continue;
                    }
                    crate::atomic_fs::create_dir_all_synced_in(&root, target.parent().unwrap())?;
                    crate::atomic_fs::copy_file_synced_in(&root, &source, &target)?;
                    if let Some(meta) = old_files["files"].get(rel) {
                        crate::atomic_fs::set_meta_in(
                            &root,
                            &target,
                            meta["mode"].as_u64().unwrap_or(0o644) as u32,
                            meta["uid"].as_u64().unwrap_or(0) as u32,
                            meta["gid"].as_u64().unwrap_or(0) as u32,
                            meta["mtime"].as_i64(),
                        )?;
                        let expected_hash = recovery
                            .backup_hashes
                            .get(rel)
                            .map(String::as_str)
                            .or_else(|| meta["sha256"].as_str());
                        if let Some(want) = expected_hash {
                            let observed = crate::xpkg::sha256_file(&target)?;
                            if observed != want {
                                return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                                    "恢复文件摘要不符 {}: 期望 {}, 实际 {}",
                                    target.display(),
                                    want,
                                    observed
                                ));
                            }
                        }
                    }
                }
                for (rel, target) in old_files["links"].as_object().into_iter().flatten() {
                    let path =
                        guard.check_target(&root.join(prefix).join(rel).to_string_lossy())?;
                    if kept.contains(&path.to_string_lossy().to_string()) {
                        continue;
                    }
                    if let Some(index) = &ownership_index {
                        let owners = crate::ownership::entry_owners(
                            index,
                            &path.to_string_lossy().to_string(),
                        );
                        if !owners.is_empty()
                            && !owners.iter().any(|owner| owner == &recovery.instance_id)
                        {
                            continue;
                        }
                    }
                    crate::atomic_fs::create_dir_all_synced_in(&root, path.parent().unwrap())?;
                    crate::atomic_fs::remove_file_synced_in(&root, &path)?;
                    crate::atomic_fs::symlink_synced_in(&root, &path, target.as_str().unwrap_or(""))
                        .map_err(|e| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &e))?;
                }
                let mut directories: Vec<&Value> = old_files["directories"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .collect();
                directories.sort_by_key(|directory| {
                    std::cmp::Reverse(
                        directory["path"]
                            .as_str()
                            .unwrap_or("")
                            .matches('/')
                            .count(),
                    )
                });
                for directory in directories {
                    let relative = directory["path"].as_str().unwrap_or("/");
                    let target = if relative == "/" {
                        root.join(prefix)
                    } else {
                        root.join(prefix).join(relative)
                    };
                    let target = guard.check_directory(&target.to_string_lossy())?;
                    crate::atomic_fs::create_dir_all_synced_in(&root, &target)?;
                    crate::atomic_fs::set_meta_in(
                        &root,
                        &target,
                        directory["mode"].as_u64().unwrap_or(0o755) as u32,
                        directory["uid"].as_u64().unwrap_or(0) as u32,
                        directory["gid"].as_u64().unwrap_or(0) as u32,
                        None,
                    )?;
                }
                let saved_hooks = backup
                    .join(".xpn")
                    .join("hooks")
                    .join(recovery.instance_id.replace(['/', ':', '#'], "/"));
                if saved_hooks.is_dir() {
                    let live_hooks = guard.check_directory(
                        &db.hook_dir(&root.join(prefix), &recovery.instance_id)?
                            .to_string_lossy(),
                    )?;
                    crate::atomic_fs::remove_dir_all_synced(&live_hooks)?;
                    copy_tree(&saved_hooks, &live_hooks)?;
                }
                crate::persistence::save_ledger_ref(db, &recovery.instance_id, old_files)?;
            } else {
                let root = PathBuf::from(old_files["root"].as_str().unwrap_or(""));
                let prefix = old_files["logical_prefix"]
                    .as_str()
                    .unwrap_or("")
                    .trim_start_matches('/');
                let old_deb = recovery.old_deb.as_ref().ok_or_else(|| {
                    XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", format!("缺少 {} 的旧 deb 恢复副本", recovery.instance_id))
                })?;
                let live_hooks = db.deb_hook_dir(&root.join(prefix), &recovery.instance_id)?;
                if live_hooks.starts_with(&db.dir) {
                    crate::atomic_fs::remove_dir_all_synced(&live_hooks)?;
                }
                if let Some(backup_dir) = &recovery.backup_dir {
                    let saved_hooks = backup_dir.join("backup").join("hooks");
                    if saved_hooks.is_dir() {
                        copy_tree(&saved_hooks, &live_hooks)?;
                    }
                }
                let guard = PathGuard::new(&root)?;
                for path in crate::deb::list_deb_archive_paths(old_deb, &root)? {
                    guard.check_target(&path.to_string_lossy())?;
                }
                let archived_version = crate::deb::deb_archive_version(old_deb)?;
                if archived_version != info.version
                    && !archived_version.starts_with(&format!("{}-", info.version))
                {
                    return crate::xpkg::err_categorized(
                        "E_TRANSACTION_FAILED",
                        "transaction",
                        format!(
                            "旧 deb 归档版本与账本不一致 {}: 账本 {} 归档 {}",
                            recovery.instance_id, info.version, archived_version
                        ),
                    );
                }
                crate::deb::install_deb_file(old_deb, &root)?;
                crate::atomic_fs::sync_filesystem(&root)?;
                if let (Some(info), Some(old_files)) = (&recovery.old_info, &recovery.old_files) {
                    if let (Some(sha256), Some(files)) = (info.sha256.as_deref(), old_files["files"].as_object()) {
                        let package_path = db.dir.join("package-store").join(format!("{}.zxp", sha256));
                        if !files.is_empty() && package_path.is_file() {
                            crate::deb::restore_physical_substitutions_from_package(
                                &package_path,
                                &recovery.instance_id,
                                &root,
                                old_files["logical_prefix"].as_str().unwrap_or("/"),
                                files,
                            )?;
                            crate::atomic_fs::sync_filesystem(&root)?;
                        }
                    }
                }
                let old_deb_name = deb_name(&recovery.instance_id);
                match crate::deb::query_deb_status(&old_deb_name, &root)? {
                    Some(status)
                        if status.is_installed() && status.version == archived_version => {}
                    other => {
                        return crate::xpkg::err_categorized(
                            "E_TRANSACTION_FAILED",
                            "transaction",
                            format!(
                                "恢复后 dpkg 状态/版本校验失败 {}: 期望 {} {} 实际 {:?}",
                                recovery.instance_id, old_deb_name, archived_version, other
                            ),
                        )
                    }
                }
                let cached = db.deb_path(&recovery.instance_id)?;
                crate::atomic_fs::create_dir_all_synced(cached.parent().unwrap())?;
                crate::atomic_fs::copy_file_synced(old_deb, &cached)?;
                crate::persistence::save_ledger_ref(db, &recovery.instance_id, old_files)?;
            }
        }
    }
    Ok(())
}

/// 操作结果中 `outputs` 的持久化投影。remove 把 kept 集合与
/// `allow_breaking_deps` 同意写在这里，undo/recover 只能从这里读取。
fn operation_outputs(dir: &Path) -> Value {
    let path = dir.join("result.json");
    if !path.is_file() {
        return json!({});
    }
    read_json_file(&path)
        .ok()
        .and_then(|value| value["outputs"].as_object().cloned())
        .map(Value::Object)
        .unwrap_or_else(|| json!({}))
}

fn recovery_names(dir: &Path) -> Vec<PathBuf> {
    let packages = dir.join("packages");
    std::fs::read_dir(packages)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().map(|ext| ext == "json").unwrap_or(false))
        .collect()
}

fn changed_binding_ids(before: &State, after: &State) -> Vec<String> {
    let mut ids: Vec<String> = before
        .environment_bindings
        .keys()
        .chain(after.environment_bindings.keys())
        .cloned()
        .collect();
    ids.sort();
    ids.dedup();
    ids.into_iter()
        .filter(|id| before.environment_bindings.get(id) != after.environment_bindings.get(id))
        .collect()
}

fn finish_interrupted_capture(dir: &Path) -> Result<()> {
    let mut sync = crate::atomic_fs::DirectorySync::new();
    let operation_path = dir.join("operation.json");
    let mut operation = read_json_file(&operation_path)?;
    let stage = operation["stage"].as_str().unwrap_or("execute").to_string();
    operation["status"] = json!("failed");
    crate::action::write_json_atomic_with_sync(&operation_path, &operation, Some(&mut sync))?;
    write_operation_result(
        dir,
        "failed",
        &stage,
        json!({}),
        crate::action::structured_error(
            "operation_interrupted",
            "transaction_failed",
            format!("操作在 {} 阶段中断,输入档案已保留", stage),
        ),
        "not_needed",
        &mut sync,
    )?;
    sync.sync_all()
}

pub fn recover_all(db: &StateDb) -> Result<()> {
    let directories = operation_dirs(db);
    let mut active = Vec::new();
    for dir in directories {
        let operation_path = dir.join("operation.json");
        if !operation_path.is_file() {
            // 崩溃窗口可能只留下事务捕获目录（尚无 operation.json / 目标/状态写入）。
            // 仅清理确认由 XPN 创建的已知捕获文件；含未知文件时保留现场并报错。
            const ALLOWED: [&str; 4] = [
                "packages",
                "state-revision.before",
                "files-index.before.json",
                "files-index.before.absent",
            ];
            let entries: Vec<String> = std::fs::read_dir(&dir)
                .map_err(|e| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &e))?
                .flatten()
                .map(|entry| entry.file_name().to_string_lossy().to_string())
                .collect();
            if entries.iter().all(|name| ALLOWED.contains(&name.as_str())) {
                std::fs::remove_dir_all(&dir).map_err(|e| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &e))?;
                continue;
            }
            return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
                "孤儿操作目录包含未识别文件，拒绝自动删除并保留现场: {}",
                dir.display()
            ));
        }
        active.push(dir);
    }
    let directories = active;
    let mut history_sequences = BTreeSet::new();
    for dir in &directories {
        let operation = read_json_file(&dir.join("operation.json"))?;
        if let Some(sequence) = operation["history_seq"].as_u64() {
            if !history_sequences.insert(sequence) {
                return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("history sequence 重复: {}", sequence));
            }
        }
        let transaction_path = dir.join("transaction.json");
        if transaction_path.is_file() {
            Transaction::load(dir.clone())?;
        }
    }
    for dir in directories {
        let transaction_path = dir.join("transaction.json");
        if !transaction_path.is_file() {
            let operation = read_json_file(&dir.join("operation.json"))?;
            if operation["status"].as_str() == Some("running")
                && !dir.join("result.json").is_file()
            {
                // begin 在写入 operation.json 后、transaction.json 前中断：没有事务
                // 标记也没有产品/状态变更，统一标记为中断失败并保留档案。
                finish_interrupted_capture(&dir)?;
            }
            continue;
        }
        Transaction::load(dir)?.recover(db)?;
    }
    Ok(())
}

/// A-DEC-01：为 remove 等无介质操作查找被操作实例最近安装来源操作的
/// Contract 原始字节归档（返回 (source_operate_id, input/contract.json)）。
pub fn origin_contracts_for_instances(
    db: &StateDb,
    instances: &BTreeSet<String>,
) -> Result<Vec<(String, PathBuf)>> {
    let mut selected: BTreeMap<String, (u64, String, PathBuf)> = BTreeMap::new();
    for dir in operation_dirs(db) {
        let contract_path = dir.join("input").join("contract.json");
        if !contract_path.is_file() {
            continue;
        }
        let raw = std::fs::read(&contract_path).map_err(|error| {
            crate::xpkg::coded_err(
                "E_HISTORY_MATERIAL_CORRUPT",
                "history",
                Some("/input/contract.json"),
                format!("无法读取来源 Contract 原始字节 {}: {}", contract_path.display(), error),
            )
        })?;
        let contract_value = crate::json_io::parse_strict_json(&raw, "来源 Contract")
            .map_err(|error| {
                crate::xpkg::coded_err(
                    "E_HISTORY_MATERIAL_CORRUPT",
                    "history",
                    Some("/input/contract.json"),
                    format!("来源 Contract 非法 {}: {}", contract_path.display(), error),
                )
            })?;
        let mut contract: crate::contract::Contract =
            serde_json::from_value(contract_value).map_err(|error| {
                crate::xpkg::coded_err(
                    "E_HISTORY_MATERIAL_CORRUPT",
                    "history",
                    Some("/input/contract.json"),
                    format!("来源 Contract 非法 {}: {}", contract_path.display(), error),
                )
            })?;
        contract.validate().map_err(|error| {
            crate::xpkg::coded_err(
                "E_HISTORY_MATERIAL_CORRUPT",
                "history",
                Some("/input/contract.json"),
                format!(
                    "来源 Contract 校验失败 {}: {}",
                    contract_path.display(),
                    error.message
                ),
            )
        })?;
        let stored_digest = contract.digest.clone();
        contract.recompute_digest()?;
        if contract.digest != stored_digest {
            return Err(crate::xpkg::coded_err(
                "E_HISTORY_MATERIAL_CORRUPT",
                "history",
                Some("/input/contract.json"),
                format!("来源 Contract digest 与内容不符: {}", contract_path.display()),
            ));
        }
        let seq = operation_sequence(&dir).unwrap_or(0);
        let op_id = dir
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        for package in &contract.packages {
            if !instances.contains(&package.instance_id) {
                continue;
            }
            let replace = selected
                .get(&package.instance_id)
                .is_none_or(|(existing_seq, _, _)| *existing_seq <= seq);
            if replace {
                selected.insert(
                    package.instance_id.clone(),
                    (seq, op_id.clone(), contract_path.clone()),
                );
            }
        }
    }
    for instance in instances {
        if !selected.contains_key(instance) {
            return Err(crate::xpkg::coded_err(
                "E_HISTORY_MATERIAL_MISSING",
                "history",
                Some("/input/contract.json"),
                format!("找不到实例 {} 的来源 Contract 原始字节", instance),
            ));
        }
    }
    let mut unique: BTreeMap<String, (String, PathBuf)> = BTreeMap::new();
    for (_, (_, op_id, path)) in selected {
        let key = path.to_string_lossy().to_string();
        unique.entry(key).or_insert((op_id, path));
    }
    Ok(unique.into_values().collect())
}

fn operation_dirs(db: &StateDb) -> Vec<PathBuf> {
    let root = db.dir.join("operations");
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.symlink_metadata()
                .map(|metadata| metadata.is_dir() && !metadata.file_type().is_symlink())
                .unwrap_or(false)
        })
        .collect();
    dirs.sort_by(|left, right| {
        operation_sequence(left)
            .cmp(&operation_sequence(right))
            .then_with(|| left.cmp(right))
    });
    dirs
}

fn operation_field_pointer(id: &str, field: &str) -> String {
    format!(
        "/operations/{}/{}",
        id.replace('~', "~0").replace('/', "~1"),
        field
    )
}

fn pending_error(id: &str, field: &str, message: String) -> XpkgError {
    crate::xpkg::coded_err(
        "E_OPERATION_REFERENCE_INVALID",
        "state",
        Some(&operation_field_pointer(id, field)),
        message,
    )
}

/// D05：operations 目录严格扫描。目录缺失表示无 operations；存在但不可读、
/// 为符号链接或包含异常条目时明确失败，不能当成空 pending。
fn strict_operation_dirs(db: &StateDb) -> Result<Vec<PathBuf>> {
    let root = db.dir.join("operations");
    match std::fs::symlink_metadata(&root) {
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(Vec::new());
        }
        Err(error) => {
            return Err(pending_error(
                "operations",
                "dir",
                format!("无法读取 operations 目录 {}: {}", root.display(), error),
            ))
        }
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return Err(pending_error(
                "operations",
                "dir",
                format!("operations 路径不是真实目录: {}", root.display()),
            ))
        }
        Ok(_) => {}
    }
    let entries = std::fs::read_dir(&root).map_err(|error| {
        pending_error(
            "operations",
            "dir",
            format!("operations 目录不可读 {}: {}", root.display(), error),
        )
    })?;
    let mut dirs = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|error| {
            pending_error(
                "operations",
                "dir",
                format!("operations 条目不可读 {}: {}", root.display(), error),
            )
        })?;
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let metadata = std::fs::symlink_metadata(&path).map_err(|error| {
            pending_error(
                &name,
                "dir",
                format!("无法读取 operation 条目 {}: {}", path.display(), error),
            )
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(pending_error(
                &name,
                "dir",
                format!("operation 条目必须是真实目录: {}", path.display()),
            ));
        }
        dirs.push(path);
    }
    dirs.sort_by(|left, right| {
        operation_sequence(left)
            .cmp(&operation_sequence(right))
            .then_with(|| left.cmp(right))
    });
    Ok(dirs)
}

fn validate_operation_record_for_scan(
    dir: &Path,
    id: &str,
    operation: &Value,
) -> Result<String> {
    if !crate::xpkg::spec_supported(operation["spec"].as_str().unwrap_or(""))
        || operation["type"].as_str().is_none()
    {
        return Err(pending_error(
            id,
            "operation.json",
            format!("operation 记录 spec/type 非法: {}", dir.display()),
        ));
    }
    for field in ["operate_id", "status", "stage"] {
        if operation[field].as_str().is_none_or(str::is_empty) {
            return Err(pending_error(
                id,
                field,
                format!("operation 记录缺少关键字段 {}: {}", field, dir.display()),
            ));
        }
    }
    if operation["type"].as_str() == Some("operation") {
        const ALLOWED: [&str; 15] = [
            "command", "command_sha256", "deployment_id", "history_seq", "kind",
            "media_sha256", "operate_id", "parent_operate_id", "pid",
            "signature", "source", "spec", "stage", "status", "type",
        ];
        if let Some(field) = operation.as_object().and_then(|object| {
            object.keys().find(|field| !ALLOWED.contains(&field.as_str()))
        }) {
            return Err(pending_error(
                id,
                &field.clone(),
                format!("operation 记录包含未知字段 {}: {}", field, dir.display()),
            ));
        }
        for field in ["kind", "pid"] {
            if operation.get(field).is_none() {
                return Err(pending_error(
                    id,
                    field,
                    format!("operation 记录缺少关键字段 {}: {}", field, dir.display()),
                ));
            }
        }
        let positive = operation["history_seq"]
            .as_u64()
            .is_some_and(|seq| seq > 0)
            && operation["history_seq"].is_number();
        if !positive {
            return Err(crate::xpkg::coded_err(
                "E_HISTORY_SEQ_INVALID",
                "history",
                Some(&format!("/operations/{}/history_seq", id)),
                format!("operation history_seq 必须为 >0 整数: {}", dir.display()),
            ));
        }
    }
    if operation["operate_id"].as_str() != Some(id) {
        return Err(pending_error(
            id,
            "operate_id",
            format!(
                "operation operate_id 与目录不一致（磁盘 operation 记录不一致）: {} != {}",
                operation["operate_id"], id
            ),
        ));
    }
    let status = operation["status"].as_str().unwrap_or("");
    if !["running", "succeeded", "failed", "recovered"].contains(&status) {
        return Err(pending_error(
            id,
            "status",
            format!("operation status 未知 {:?}: {}", status, dir.display()),
        ));
    }
    Ok(status.to_string())
}

fn validate_result_record_for_scan(dir: &Path, id: &str, result: &Value) -> Result<String> {
    if result["spec"].as_str() != Some(crate::xpkg::SPEC_VERSION)
        || result["type"] != "operation-result"
    {
        return Err(pending_error(
            id,
            "result.json",
            format!("result 记录 spec/type 非法: {}", dir.display()),
        ));
    }
    if result["operate_id"].as_str().is_none_or(str::is_empty) {
        return Err(pending_error(
            id,
            "operate_id",
            format!("result 记录缺少 operate_id: {}", dir.display()),
        ));
    }
    const ALLOWED: [&str; 15] = [
        "command", "command_sha256", "dpkg_state", "error", "external_effects",
        "operate_id", "outputs", "parents", "plan_digest", "plan_file_sha256",
        "recovery", "spec", "stage", "status", "type",
    ];
    if let Some(field) = result
        .as_object()
        .and_then(|object| object.keys().find(|field| !ALLOWED.contains(&field.as_str())))
    {
        return Err(pending_error(
            id,
            &field.clone(),
            format!("result 记录包含未知字段 {}: {}", field, dir.display()),
        ));
    }
    let status = result["status"].as_str().unwrap_or("");
    if ![
        "success",
        "succeeded",
        "success_with_warnings",
        "failed",
        "recovered",
    ]
    .contains(&status)
    {
        return Err(pending_error(
            id,
            "result.status",
            format!("result status 未知 {:?}: {}", status, dir.display()),
        ));
    }
    Ok(status.to_string())
}

fn read_json_file(path: &Path) -> Result<Value> {
    crate::action::read_json(path)
}

/// D05：operations 严格扫描是 pending、恢复需求和写操作门禁的唯一运行时权威。
/// installed.json.pending_operations 永不参与此判断。
pub fn pending_operations(db: &StateDb) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for dir in strict_operation_dirs(db)? {
        let id = dir
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let operation_path = dir.join("operation.json");
        let transaction_path = dir.join("transaction.json");
        let result_path = dir.join("result.json");
        let regular_file_state = |path: &Path, label: &str| -> Result<bool> {
            match std::fs::symlink_metadata(path) {
                Ok(metadata) if metadata.is_file() && !metadata.file_type().is_symlink() => {
                    Ok(true)
                }
                Ok(_) => Err(pending_error(
                    &id,
                    label,
                    format!("{} 必须是普通文件，拒绝 FIFO/目录/符号链接: {}", label, path.display()),
                )),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
                Err(error) => Err(pending_error(
                    &id,
                    label,
                    format!("无法读取 {}: {}", path.display(), error),
                )),
            }
        };
        let operation_exists = regular_file_state(&operation_path, "operation.json")?;
        let transaction_exists = regular_file_state(&transaction_path, "transaction.json")?;
        let result_exists = regular_file_state(&result_path, "result.json")?;
        if !operation_exists {
            if transaction_exists || result_exists {
                return Err(pending_error(
                    &id,
                    "operation.json",
                    format!("operation.json 缺失但存在其他事务档案: {}", dir.display()),
                ));
            }
            // 无 transaction 的合法初始化窗口（begin 捕获期间）继续视为 pending。
            result.push(id);
            continue;
        }
        let operation = read_json_file(&operation_path).map_err(|error| {
            pending_error(
                &id,
                "operation.json",
                format!("operation 记录损坏 {}: {}", operation_path.display(), error),
            )
        })?;
        let operation_status = validate_operation_record_for_scan(&dir, &id, &operation)?;
        let has_result = result_exists;
        let result_status = if has_result {
            let value = read_json_file(&result_path).map_err(|error| {
                pending_error(
                    &id,
                    "result.json",
                    format!("result 记录损坏 {}: {}", result_path.display(), error),
                )
            })?;
            Some(validate_result_record_for_scan(&dir, &id, &value)?)
        } else {
            None
        };
        if !transaction_exists {
            match operation_status.as_str() {
                "running" => {
                    if has_result {
                        return Err(pending_error(
                            &id,
                            "result.json",
                            format!(
                                "operation 仍为 running 但已有 result.json: {}",
                                dir.display()
                            ),
                        ));
                    }
                    result.push(id);
                }
                "succeeded" => {
                    if !matches!(
                        result_status.as_deref(),
                        Some("success") | Some("succeeded") | Some("success_with_warnings")
                    ) {
                        return Err(pending_error(
                            &id,
                            "result.json",
                            format!(
                                "operation 已 succeeded 但 result 缺失或状态不一致: {}",
                                dir.display()
                            ),
                        ));
                    }
                }
                "failed" | "recovered" => {
                    if result_status.as_deref() != Some(operation_status.as_str()) {
                        return Err(pending_error(
                            &id,
                            "result.json",
                            format!(
                                "operation {} 与 result 状态不一致: {}",
                                operation_status,
                                dir.display()
                            ),
                        ));
                    }
                }
                _ => {}
            }
            continue;
        }
        Transaction::load(dir.clone()).map_err(|error| {
            pending_error(&id, "transaction.json", error.message)
        })?;
        let transaction = read_json_file(&transaction_path).map_err(|error| {
            pending_error(
                &id,
                "transaction.json",
                format!(
                    "transaction 记录损坏 {}: {}",
                    transaction_path.display(),
                    error
                ),
            )
        })?;
        let tx_status = transaction["status"].as_str().unwrap_or("");
        if !["applying", "recovering", "committed", "recovered"].contains(&tx_status) {
            return Err(pending_error(
                &id,
                "transaction.status",
                format!(
                    "transaction status 非法/未知 {:?}: {}",
                    tx_status,
                    transaction_path.display()
                ),
            ));
        }
        match tx_status {
            "applying" | "recovering" => {
                // 未提交事务在 result/operation 元数据写入与事务提交标记之间存在
                // 真实断电窗口（commit_inner 先写 result/operation 状态，再写
                // committed 标记）。这些记录必须按 pending 回滚，而不是被误判为
                // 永久损坏；仅当记录本身不符合成功结果形态时才拒绝。
                if operation_status == "succeeded" {
                    if !matches!(
                        result_status.as_deref(),
                        Some("success") | Some("succeeded") | Some("success_with_warnings")
                    ) {
                        return Err(pending_error(
                            &id,
                            "result.json",
                            format!(
                                "transaction {} 与 operation succeeded 但 result 缺失或状态非法: {}",
                                tx_status,
                                dir.display()
                            ),
                        ));
                    }
                } else if operation_status == "running" && has_result {
                    if !matches!(
                        result_status.as_deref(),
                        Some("success") | Some("succeeded") | Some("success_with_warnings")
                    ) {
                        return Err(pending_error(
                            &id,
                            "result.json",
                            format!(
                                "operation running 且 result 状态非法: {}",
                                dir.display()
                            ),
                        ));
                    }
                }
                result.push(id);
            }
            "committed" => {
                if operation_status != "succeeded" {
                    return Err(pending_error(
                        &id,
                        "status",
                        format!(
                            "transaction committed 但 operation 状态为 {}: {}",
                            operation_status,
                            dir.display()
                        ),
                    ));
                }
                if !has_result {
                    return Err(pending_error(
                        &id,
                        "result.json",
                        format!("transaction committed 但缺少 result.json: {}", dir.display()),
                    ));
                }
                if !matches!(
                    result_status.as_deref(),
                    Some("success") | Some("succeeded") | Some("success_with_warnings")
                ) {
                    return Err(pending_error(
                        &id,
                        "result.status",
                        format!(
                            "transaction committed 但 result 状态为 {:?}: {}",
                            result_status,
                            dir.display()
                        ),
                    ));
                }
            }
            "recovered" => {
                if !["recovered", "failed"].contains(&operation_status.as_str()) {
                    return Err(pending_error(
                        &id,
                        "status",
                        format!(
                            "transaction recovered 但 operation 状态为 {}: {}",
                            operation_status,
                            dir.display()
                        ),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(result)
}

pub fn latest_result(db: &StateDb) -> Result<Value> {
    let mut directories = operation_dirs(db);
    directories.reverse();
    for directory in directories {
        let operation = read_json_file(&directory.join("operation.json"))?;
        if operation["status"] == "succeeded" && directory.join("result.json").is_file() {
            return read_json_file(&directory.join("result.json"));
        }
    }
    crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", "没有已成功的操作结果".to_string())
}

fn validate_history_plan(dir: &Path, result: &Value) -> Result<()> {
    let plan_path = dir.join("plan.json");
    if result.get("plan_sha256").is_some() {
        return Err(crate::xpkg::coded_err(
            "E_PLAN_DIGEST_INVALID",
            "plan_digest",
            Some("plan_sha256"),
            "History 包含已弃用 plan_sha256 字段".to_string(),
        ));
    }
    if plan_path.is_file() {
        let digest = result["plan_digest"].as_str().ok_or_else(|| {
            crate::xpkg::coded_err(
                "E_PLAN_DIGEST_INVALID",
                "plan_digest",
                Some("plan_digest"),
                "History result 缺少 plan_digest".to_string(),
            )
        })?;
        if !digest
            .strip_prefix("sha256:")
            .is_some_and(|hex| {
                hex.len() == 64
                    && hex
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
        {
            return Err(crate::xpkg::coded_err(
                "E_PLAN_DIGEST_INVALID",
                "plan_digest",
                Some("plan_digest"),
                format!("History plan_digest 格式非法: {:?}", digest),
            ));
        }
        let expected_file_sha = result["plan_file_sha256"].as_str().ok_or_else(|| {
            crate::xpkg::coded_err(
                "E_PLAN_FILE_SHA256_MISMATCH",
                "plan_digest",
                Some("plan_file_sha256"),
                "History result 缺少 plan_file_sha256".to_string(),
            )
        })?;
        let actual_file_sha = crate::xpkg::sha256_file(&plan_path)?;
        if actual_file_sha != expected_file_sha {
            return Err(crate::xpkg::coded_err(
                "E_PLAN_FILE_SHA256_MISMATCH",
                "plan_digest",
                Some("plan_file_sha256"),
                format!(
                    "归档 plan.json 文件摘要不符: 期望 {} 实际 {}",
                    expected_file_sha, actual_file_sha
                ),
            ));
        }
        let plan_value = read_json_file(&plan_path)?;
        let mut body = plan_value.clone();
        if let Some(object) = body.as_object_mut() {
            object.remove("plan_digest");
            object.remove("plan_sha256_digest_placeholder");
        }
        let text = serde_json::to_string(&body)
            .map_err(|error| XpkgError::io_categorized("E_TRANSACTION_FAILED", "transaction", &error, format!("归档 plan 序列化失败: {}", error)))?;
        let actual_digest = format!("sha256:{}", crate::xpkg::sha256_bytes(text.as_bytes()));
        if actual_digest != digest {
            return Err(crate::xpkg::coded_err(
                "E_PLAN_DIGEST_MISMATCH",
                "plan_digest",
                Some("plan_digest"),
                format!(
                    "归档 plan plan_digest 不符: 期望 {} 实际 {}",
                    digest, actual_digest
                ),
            ));
        }
    }
    Ok(())
}

pub fn history_list(db: &StateDb) -> Result<Vec<Value>> {
    let mut committed: Vec<(PathBuf, Value, Value, State)> = Vec::new();
    for dir in operation_dirs(db) {
        let operation = read_json_file(&dir.join("operation.json"))?;
        let result_path = dir.join("result.json");
        if result_path.is_file() {
            let stored_result = read_json_file(&result_path)?;
            validate_history_plan(&dir, &stored_result)?;
        }
        let transaction_path = dir.join("transaction.json");
        let transaction = if transaction_path.is_file() {
            read_json_file(&transaction_path)?
        } else {
            json!({})
        };
        // T-DEC-02：History 只投影 committed 节点；failed/recovered 仅保留档案。
        if transaction["status"].as_str() != Some("committed") {
            continue;
        }
        let after_path = dir.join("state.after.json");
        let after_value = read_json_file(&after_path).map_err(|error| {
            crate::xpkg::coded_err(
                "E_HISTORY_UNRESOLVABLE",
                "history",
                Some("/state.after.json"),
                format!(
                    "committed 操作缺少可读 state.after: {}: {}",
                    dir.display(),
                    error
                ),
            )
        })?;
        let after = State::from_document(after_value).map_err(|error| {
            crate::xpkg::coded_err(
                "E_HISTORY_UNRESOLVABLE",
                "history",
                Some("/state.after.json"),
                format!(
                    "committed 操作 state.after 非法: {}: {}",
                    dir.display(),
                    error.message
                ),
            )
        })?;
        committed.push((dir, operation, transaction, after));
    }
    // T-DEC-02：最新 committed 节点的 state.after 必须与当前 State 一致；
    // 不一致时拒绝把损坏/注入历史视为有效（不伪造有效历史）。
    if db.has_state() {
        if let Some((latest_dir, _, _, latest_after)) = committed
            .iter()
            .max_by_key(|(_, operation, _, _)| operation["history_seq"].as_u64().unwrap_or(0))
        {
            let mut current = db.load()?;
            let mut expected = latest_after.clone();
            // updated_at/next_history_seq 是运行期计数/时间戳；失败事务恢复后
            // 重写它们不构成业务 state.after 不一致。
            current.updated_at = None;
            expected.updated_at = None;
            current.next_history_seq = 0;
            expected.next_history_seq = 0;
            current.pending_operations.clear();
            expected.pending_operations.clear();
            if current != expected {
                return Err(crate::xpkg::coded_err(
                    "E_HISTORY_STATE_MISMATCH",
                    "history",
                    Some("/state.after.json"),
                    format!(
                        "最新 committed 操作 {} 的 state.after 与当前 State 不一致（T-DEC-02 fail-closed）",
                        latest_dir.display()
                    ),
                ));
            }
        }
    }
    let mut result = Vec::new();
    for (dir, operation, transaction, _) in committed {
        result.push(json!({
            "spec": crate::xpkg::SPEC_VERSION,
            "type": "operation-summary",
            "operate_id": dir.file_name().unwrap().to_string_lossy(),
            "history_seq": operation["history_seq"],
            "kind": operation["kind"],
            "source": operation["source"],
            "status": operation["status"],
            "completed": transaction["completed"],
        }));
    }
    Ok(result)
}

fn history_dir(db: &StateDb, id: &str) -> Result<PathBuf> {
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("operation-id 非法: {}", id));
    }
    let dir = db.dir.join("operations").join(id);
    if std::fs::symlink_metadata(&dir)
        .map(|metadata| !metadata.is_dir() || metadata.file_type().is_symlink())
        .unwrap_or(true)
    {
        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!("操作历史不存在或不是真实目录: {}", id));
    }
    Ok(dir)
}

pub fn history_show(db: &StateDb, id: &str) -> Result<Value> {
    let dir = history_dir(db, id)?;
    let operation = read_json_file(&dir.join("operation.json"))?;
    let result_path = dir.join("result.json");
    let result = if result_path.is_file() {
        read_json_file(&result_path)?
    } else {
        json!({})
    };
    let transaction_path = dir.join("transaction.json");
    let transaction = if transaction_path.is_file() {
        read_json_file(&transaction_path)?
    } else {
        json!({})
    };
    let before_path = dir.join("state.before.json");
    let before = if before_path.is_file() {
        read_json_file(&before_path)?
    } else {
        json!({})
    };
    let after_path = dir.join("state.after.json");
    let after = if after_path.is_file() {
        read_json_file(&after_path)?
    } else {
        json!({})
    };
    let plan_path = dir.join("plan.json");
    let plan = if plan_path.is_file() {
        read_json_file(&plan_path)?
    } else {
        json!({})
    };
    if result_path.is_file() {
        validate_history_plan(&dir, &result)?;
    }
    let mut packages = Vec::new();
    for path in recovery_names(&dir) {
        packages.push(read_json_file(&path)?);
    }
    let mut bindings = Vec::new();
    for path in std::fs::read_dir(dir.join("bindings"))
        .into_iter()
        .flatten()
        .flatten()
    {
        bindings.push(read_json_file(&path.path())?);
    }
    Ok(json!({
        "spec": crate::xpkg::SPEC_VERSION,
        "type": "history",
        "operation": operation,
        "result": result,
        "transaction": transaction,
        "before": before,
        "after": after,
        "plan": plan,
        "packages": packages,
        "bindings": bindings,
        "input": dir.join("input"),
    }))
}

fn deb_archive_file_count(value: &Value) -> Result<u64> {
    let path = value
        .as_str()
        .ok_or_else(|| XpkgError::new_categorized("E_TRANSACTION_FAILED", "transaction", "deb 历史缺少物化包路径".to_string()))?;
    let output = std::process::Command::new("dpkg-deb")
        .arg("-c")
        .arg(path)
        .output()
        .map_err(|e| XpkgError::from_io_error("E_TRANSACTION_FAILED", "transaction", &e))?;
    if !output.status.success() {
        return crate::xpkg::err_categorized("E_TRANSACTION_FAILED", "transaction", format!(
            "无法读取历史 deb {}: {}",
            path,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| !line.trim_end().ends_with('/'))
        .count() as u64)
}

pub fn history_diff(db: &StateDb, id: &str) -> Result<Value> {
    let shown = history_show(db, id)?;
    let mut result = Vec::new();
    for package in shown["packages"].as_array().into_iter().flatten() {
        let name = package["instance_id"].as_str().unwrap_or("");
        let old_info = &package["old_info"];
        let new_info = &shown["after"]["packages"][name];
        let count = |value: &Value| {
            value["files"].as_object().map(|v| v.len()).unwrap_or(0)
                + value["links"].as_object().map(|v| v.len()).unwrap_or(0)
        };
        let old_file_count = if old_info["as"].as_str() == Some("deb") {
            deb_archive_file_count(&package["old_deb"])?
        } else {
            count(&package["old_files"]) as u64
        };
        let new_file_count = if !new_info.is_object() {
            0
        } else if new_info["as"].as_str() == Some("deb") {
            deb_archive_file_count(&package["new_deb"])?
        } else {
            count(&package["new_files"]) as u64
        };
        result.push(json!({
            "spec": crate::xpkg::SPEC_VERSION,
            "type": "package-diff",
            "instance_id": name,
            "provider": package["provider"],
            "action": package["action"],
            "old_version": old_info["version"],
            "new_version": new_info["version"],
            "old_build_id": old_info["build_id"],
            "new_build_id": new_info["build_id"],
            "old_strategy": old_info["as"],
            "new_strategy": new_info["as"],
            "old_prefix": package["old_files"]["logical_prefix"],
            "new_prefix": if new_info.is_object() { package["new_prefix"].clone() } else { Value::Null },
            "old_file_count": old_file_count,
            "new_file_count": new_file_count,
            "backup_dir": package["backup_dir"],
        }));
    }
    for binding in shown["bindings"].as_array().into_iter().flatten() {
        let old = &binding["old_binding"];
        let new = &binding["new_binding"];
        result.push(json!({
            "spec": crate::xpkg::SPEC_VERSION, "type": "package-diff", "instance_id": binding["instance_id"],
            "provider": "system", "action": "系统绑定",
            "old_version": old["expected_version"], "new_version": new["expected_version"],
            "old_build_id": Value::Null, "new_build_id": Value::Null,
            "old_strategy": Value::Null, "new_strategy": Value::Null,
            "old_prefix": old["target_root"], "new_prefix": new["target_root"],
            "old_file_count": 0, "new_file_count": 0, "backup_dir": Value::Null,
        }));
    }
    Ok(json!({
        "spec": crate::xpkg::SPEC_VERSION,
        "type": "package-diff",
        "items": result,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revision_write_failure_never_marks_committed_and_can_recover() {
        let temp = tempfile::tempdir().unwrap();
        let db = StateDb::at(temp.path());
        db.ensure_dir().unwrap();
        let mut state = State::default();
        let tx = Transaction::begin(&db, &state).unwrap();
        db.stamp_commit_state(&mut state).unwrap();
        db.save(&state).unwrap();
        std::fs::create_dir(db.dir.join("state-revision")).unwrap();

        assert!(tx.commit(&state, &db).is_err());
        let operation = operation_dirs(&db).pop().unwrap();
        let transaction = read_json_file(&operation.join("transaction.json")).unwrap();
        assert_eq!(transaction["status"], "recovering");

        std::fs::remove_dir(db.dir.join("state-revision")).unwrap();
        recover_all(&db).unwrap();
        let transaction = read_json_file(&operation.join("transaction.json")).unwrap();
        assert_eq!(transaction["status"], "recovered");
        let recovered_operation = read_json_file(&operation.join("operation.json")).unwrap();
        assert_eq!(recovered_operation["status"], "recovered");
        let recovered_result = read_json_file(&operation.join("result.json")).unwrap();
        assert_eq!(recovered_result["status"], "recovered");
        assert!(db.load().unwrap().packages.is_empty());
        assert_eq!(db.revision().unwrap(), 0);
    }

    #[test]
    fn restore_overwrites_rejects_root_internal_symlink_parent() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let opdir = root.join(".xpn/operations/op");
        let backup_dir = opdir.join("overwrites");
        std::fs::create_dir_all(&backup_dir).unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let sentinel = outside.join("victim");
        std::fs::write(&sentinel, "sentinel\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let backup = backup_dir.join("0-victim");
        std::fs::write(&backup, "old\n").unwrap();
        let backup_sha = crate::xpkg::sha256_file(&backup).unwrap();
        let records = json!([{
            "path": root.join("link/victim").to_string_lossy(),
            "kind": "file",
            "backup": backup.to_string_lossy(),
            "backup_sha256": backup_sha,
            "mode": 0o644,
            "uid": unsafe { libc::geteuid() },
            "gid": unsafe { libc::getegid() },
            "mtime": 0,
            "managed_before": true,
        }]);
        std::fs::write(
            opdir.join("overwrites.json"),
            serde_json::to_vec(&records).unwrap(),
        )
        .unwrap();
        let error = restore_overwrites_in(&opdir, &root).unwrap_err();
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel\n");
        assert!(
            error.code == "E_PATH_INVALID" || error.message.contains("符号链接"),
            "{}",
            error.message
        );
    }

    #[test]
    fn commit_meta_failure_rolls_back_without_commit_or_pointer() {
        let temp = tempfile::tempdir().unwrap();
        let db = StateDb::at(temp.path());
        db.ensure_dir().unwrap();
        let mut state = State::default();
        let tx = Transaction::begin(&db, &state).unwrap();
        db.stamp_commit_state(&mut state).unwrap();
        db.save(&state).unwrap();
        let pointer_path = db.dir.join("successful-install.json");

        set_test_fail_commit_meta(true);
        let result = tx.commit_with_success(
            &state,
            &db,
            &pointer_path,
            json!({"operate_id": "test", "output": {}}),
        );
        set_test_fail_commit_meta(false);

        assert!(result.is_err());
        assert!(!pointer_path.exists());
        let operation = operation_dirs(&db).pop().unwrap();
        let transaction = read_json_file(&operation.join("transaction.json")).unwrap();
        assert_eq!(transaction["status"], "recovered");
        assert_eq!(db.revision().unwrap(), 0);
        assert!(db.load().unwrap().packages.is_empty());
    }
}
