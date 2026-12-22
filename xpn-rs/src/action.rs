use crate::xpkg::{sha256_file, Result, XpkgError, SPEC_VERSION};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

fn operation_id_from_epoch<T>(duration: std::result::Result<std::time::Duration, T>) -> Result<String> {
    match duration {
        Ok(duration) => Ok(format!("{}-{}", duration.as_nanos(), std::process::id())),
        Err(_) => Err(crate::xpkg::coded_err(
            "E_CLOCK_PRE_EPOCH",
            "clock",
            None,
            "系统时钟早于 Unix epoch，无法生成操作标识".to_string(),
        )),
    }
}

pub fn operation_id() -> Result<String> {
    let duration = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    operation_id_from_epoch(duration)
}
pub fn write_json_atomic(path: &Path, value: &Value) -> Result<()> {
    write_json_atomic_with_sync(path, value, None)
}

struct LimitedJsonWriter {
    buffer: Vec<u8>,
    limit: usize,
    exceeded: bool,
}

impl std::io::Write for LimitedJsonWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self.buffer.len().saturating_add(data.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "JSON document exceeds size limit",
            ));
        }
        self.buffer.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn write_json_atomic_with_sync(
    path: &Path,
    value: &Value,
    deferred_sync: Option<&mut crate::atomic_fs::DirectorySync>,
) -> Result<()> {
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| XpkgError::from_io_error("E_ACTION_FAILED", "action", &error))?
            .join(path)
    };
    let in_state_dir = path
        .components()
        .any(|component| component.as_os_str() == ".xpn");
    let default_mode = if in_state_dir { 0o600 } else { 0o644 };
    let limit = crate::json_io::MAX_JSON_DOCUMENT_SIZE as usize;
    let mut writer = LimitedJsonWriter {
        buffer: Vec::new(),
        limit,
        exceeded: false,
    };
    serde_json::to_writer_pretty(&mut writer, value)
        .map_err(|e| {
            if writer.exceeded {
                XpkgError::new_categorized("E_ACTION_FAILED", "action", format!(
                    "JSON 输出超过大小上限 {} 字节: {}",
                    crate::json_io::MAX_JSON_DOCUMENT_SIZE,
                    path.display()
                ))
            } else {
                XpkgError::io_categorized("E_ACTION_FAILED", "action", &e, format!("生成的 JSON 无法序列化: {}", e))
            }
        })?;
    writer.buffer.push(b'\n');
    let text = std::str::from_utf8(&writer.buffer)
        .map_err(|e| XpkgError::io_categorized("E_ACTION_FAILED", "action", &e, format!("生成的 JSON 无法解析: {}", e)))?;
    serde_json::from_str::<Value>(text)
        .map_err(|e| XpkgError::io_categorized("E_ACTION_FAILED", "action", &e, format!("生成的 JSON 无法解析: {}", e)))?;
    let (root, real_path) = crate::pathguard::resolve_trusted_io_path(&path)?;
    crate::atomic_fs::write_bytes_atomic(
        &root,
        &real_path,
        &writer.buffer,
        default_mode,
        unsafe { libc::geteuid() },
        unsafe { libc::getegid() },
        deferred_sync,
    )
}

pub fn copy_json_atomic(source: &Path, target: &Path) -> Result<()> {
    copy_json_atomic_with_sync(source, target, None)
}

pub fn copy_json_atomic_with_sync(
    source: &Path,
    target: &Path,
    deferred_sync: Option<&mut crate::atomic_fs::DirectorySync>,
) -> Result<()> {
    let value = read_json(source)?;
    write_json_atomic_with_sync(target, &value, deferred_sync)
}

/// 仅清理受管状态目录内由 XPN 留下的陈旧临时文件/临时目录（IOD-021-R5）。
pub fn cleanup_stale_temps(directory: &Path) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        let known_temp = (name.starts_with('.') && name.contains(".tmp-xpn-"))
            || name.starts_with(".xpn-backup-")
            || name.starts_with(".xpn-dir-");
        if !known_temp {
            continue;
        }
        let path = entry.path();
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_file() {
                let _ = std::fs::remove_file(&path);
            } else if meta.is_dir()
                && (name.starts_with(".xpn-dir-") || name.contains(".tmp-xpn-"))
            {
                let _ = std::fs::remove_dir_all(&path);
            }
        }
    }
}
/// 递归清理受管状态目录树内由 XPN 留下的陈旧临时文件/临时目录。
pub fn cleanup_stale_temps_tree(root: &Path) {
    let Ok(walker) = std::fs::symlink_metadata(root) else {
        return;
    };
    if !walker.is_dir() {
        return;
    }
    cleanup_stale_temps(root);
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .min_depth(1)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_dir() {
            cleanup_stale_temps(entry.path());
        }
    }
}

pub fn read_json(path: &Path) -> Result<Value> {
    crate::json_io::read_strict_json(path).map_err(|error| XpkgError::new_categorized("E_ACTION_FAILED", "action", error.to_string()))
}

pub fn canonical_json_sha256(value: &Value) -> String {
    let text = format!("{}\n", serde_json::to_string_pretty(value).unwrap());
    crate::xpkg::sha256_bytes(text.as_bytes())
}

pub fn structured_error(code: &str, category: &str, message: impl Into<String>) -> Value {
    json!({
        "code": code,
        "category": category,
        "message": message.into(),
        "retryable": code == "E_LOCK_BUSY",
    })
}

pub fn structured_error_from(error: &crate::xpkg::XpkgError) -> Value {
    let mut value = json!({
        "code": error.code,
        "category": error.category,
        "message": error.message,
        "retryable": error.retryable,
    });
    if let Some(field) = &error.field {
        value["field"] = json!(field);
    }
    if let Some(detail) = &error.detail {
        value["detail"] = json!(detail);
    }
    value
}

pub fn operation_result(
    operation: &Value,
    status: &str,
    stage: &str,
    outputs: Value,
    error: Value,
    recovery: &str,
) -> Value {
    let input = operation["input"].clone();
    let command = if input["command"].is_object() {
        &input["command"]
    } else {
        &operation["command"]
    };
    let command_name = command["command"]
        .as_str()
        .or_else(|| operation["kind"].as_str())
        .unwrap_or("operation");
    let command_sha256 = if input["command_sha256"].is_string() {
        input["command_sha256"].clone()
    } else if operation["command_sha256"].is_string() {
        operation["command_sha256"].clone()
    } else if command.is_object() {
        json!(canonical_json_sha256(command))
    } else {
        Value::Null
    };
    let mut parents = Vec::new();
    for value in input["parent_operate_ids"].as_array().into_iter().flatten() {
        if let Some(id) = value.as_str().filter(|id| !id.is_empty()) {
            parents.push(json!({"operate_id": id}));
        }
    }
    if let Some(id) = input["parent_operate_id"]
        .as_str()
        .filter(|id| !id.is_empty())
    {
        parents.push(json!({"operate_id": id}));
    }
    if let Some(id) = operation["parent_operate_id"]
        .as_str()
        .filter(|id| !id.is_empty())
    {
        parents.push(json!({"operate_id": id}));
    }
    json!({
        "spec": SPEC_VERSION,
        "type": "operation-result",
        "operate_id": operation["operate_id"].as_str().or(operation["id"].as_str()).unwrap_or(""),
        "command": command_name,
        "status": status,
        "stage": stage,
        "command_sha256": command_sha256,
        "plan_digest": Value::Null,
        "plan_file_sha256": Value::Null,
        "parents": parents,
        "outputs": outputs,
        "recovery": {"status": recovery},
        "error": error,
    })
}

pub struct Action {
    pub id: String,
    record: PathBuf,
    _lock: Option<crate::lock::FileLock>,
    finished: bool,
}
impl Action {
    pub fn new(
        workspace: &Path,
        kind: &str,
        input: Value,
        lock: Option<PathBuf>,
    ) -> Result<Action> {
        if let Some(lock) = &lock {
            std::fs::create_dir_all(lock.parent().unwrap())
                .map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))?;
        }
        let lock = lock
            .map(|path| crate::lock::FileLock::acquire(&path, crate::lock::LockKind::Action))
            .transpose()?;
        let id = operation_id()?;
        let mut input = input;
        if input.get("command").is_some() {
            input["command_sha256"] = json!(canonical_json_sha256(&input["command"]));
        }
        let result = || -> Result<PathBuf> {
            recover_publications(workspace)?;
            let dir = workspace.join("operations").join(&id);
            std::fs::create_dir_all(&dir).map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))?;
            let record = dir.join("operation.json");
            write_json_atomic(
                &record,
                &json!({
                    "spec": SPEC_VERSION, "type": format!("{}-operation", kind), "operate_id": id,
                    "status": "running", "stage": "captured", "input": input, "error": Value::Null,
                }),
            )?;
            Ok(record)
        };
        let record = result()?;
        Ok(Action {
            id,
            record,
            _lock: lock,
            finished: false,
        })
    }
    fn success_pointer(&self, output: Value) -> Result<Value> {
        let operation = json!({
            "spec": SPEC_VERSION, "type": self.record_type()?, "operate_id": self.id,
            "status": "succeeded", "stage": "finished", "input": self.input()?,
            "output": output.clone(), "error": Value::Null,
        });
        write_json_atomic(&self.record, &operation)?;
        write_json_atomic(
            &self.result_path(),
            &operation_result(
                &operation,
                "success",
                "finished",
                output.clone(),
                Value::Null,
                "not_needed",
            ),
        )?;
        Ok(
            json!({"operate_id": self.id, "operation": self.record, "record": operation, "status": "succeeded", "output": output}),
        )
    }
    pub fn record_path(&self) -> &Path {
        &self.record
    }
    pub fn result_path(&self) -> PathBuf {
        self.record.with_file_name("result.json")
    }
    pub fn succeed_and_publish(&mut self, output: Value, pointer_path: &Path) -> Result<()> {
        self.success_pointer(output)
            .and_then(|pointer| write_json_atomic(pointer_path, &pointer))
    }
    pub fn complete(mut self) {
        self.finished = true;
    }
    pub fn fail(mut self, error: &XpkgError) {
        let operation = json!({
            "spec": SPEC_VERSION, "type": self.record_type().unwrap_or_else(|_| "operation".into()),
            "operate_id": self.id, "status": "failed", "stage": "execute",
            "input": self.input().unwrap_or(Value::Null),
            "error": structured_error_from(error),
        });
        let _ = write_json_atomic(&self.record, &operation);
        let _ = write_json_atomic(
            &self.result_path(),
            &operation_result(
                &operation,
                "failed",
                "execute",
                json!({}),
                operation["error"].clone(),
                "not_needed",
            ),
        );
        self.finished = true;
    }
    fn input(&self) -> Result<Value> {
        Ok(read_json(&self.record)?["input"].clone())
    }
    fn record_type(&self) -> Result<String> {
        Ok(read_json(&self.record)?["type"]
            .as_str()
            .unwrap_or("operation")
            .to_string())
    }
}
impl Drop for Action {
    fn drop(&mut self) {
        if !self.finished {
            let operation = json!({
                "spec": SPEC_VERSION, "type": self.record_type().unwrap_or_else(|_| "operation".into()),
                "operate_id": self.id, "status": "failed", "stage": "execute",
                "error": structured_error("operation_incomplete", "transaction_failed", "动作未完成或进程中断"),
            });
            let _ = write_json_atomic(&self.record, &operation);
            let _ = write_json_atomic(
                &self.result_path(),
                &operation_result(
                    &operation,
                    "failed",
                    "execute",
                    json!({}),
                    operation["error"].clone(),
                    "not_needed",
                ),
            );
        }
    }
}

pub fn validate_pointer_value(pointer: &Value) -> Result<()> {
    if pointer["status"] != "succeeded" {
        return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", "成功指针自身状态不是 succeeded".to_string());
    }
    if !pointer["record"].is_object() {
        return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", "成功指针缺少内嵌 record".to_string());
    }
    let record = pointer["record"].clone();
    if !crate::xpkg::spec_supported(record["spec"].as_str().unwrap_or(""))
        || record["status"] != "succeeded"
        || record["operate_id"] != pointer["operate_id"]
        || record["output"] != pointer["output"]
        || record["error"] != Value::Null
    {
        return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", "成功指针与 operation 的身份、状态或输出不一致".to_string());
    }
    let id = pointer["operate_id"]
        .as_str()
        .ok_or_else(|| XpkgError::new_categorized("E_ACTION_FAILED", "action", "成功指针 operate_id 非法".to_string()))?;
    if id.is_empty() || id.contains(['/', '\\', '\0']) {
        return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", "成功指针 operate_id 包含非法路径字符".to_string());
    }
    Ok(())
}

pub fn pointer(path: &Path) -> Result<Value> {
    let pointer = read_json(path)?;
    validate_pointer_value(&pointer)?;
    Ok(pointer)
}

pub fn pointer_with_recovery(path: &Path) -> Result<Value> {
    recover_publications_for_path(path)?;
    pointer(path)
}
pub fn pointer_with_hash(path: &Path, output: &Path) -> Result<Value> {
    let pointer = pointer(path)?;
    let expected = pointer["output"]["sha256"].as_str().unwrap_or("");
    if expected.is_empty() || sha256_file(output)? != expected {
        return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!("成功指针的输出摘要不符: {}", output.display()));
    }
    Ok(pointer)
}
fn remove_path_synced(path: &Path) {
    if path.is_dir() {
        let _ = crate::atomic_fs::remove_dir_all_synced(path);
    } else {
        let _ = crate::atomic_fs::remove_file_synced(path);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PublicationEntry {
    target: PathBuf,
    backup: PathBuf,
    had_target: bool,
    backup_ready: bool,
    backup_sha256: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PublicationJournal {
    spec: String,
    #[serde(rename = "type")]
    kind: String,
    state: String,
    pid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pid_start_time: Option<u64>,
    entries: Vec<PublicationEntry>,
    links: Vec<PathBuf>,
}

fn publication_dir(workspace: &Path) -> PathBuf {
    workspace.join(".xpn-publications")
}

fn save_journal(path: &Path, journal: &PublicationJournal) -> Result<()> {
    write_json_atomic(path, &serde_json::to_value(journal).unwrap())
}

fn remove_path_result(path: &Path) -> Result<()> {
    if !path.exists() {
        return Ok(());
    }
    if path.is_dir() {
        std::fs::remove_dir_all(path).map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))
    } else {
        std::fs::remove_file(path).map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))
    }
}

fn rollback_entries(entries: &[PublicationEntry]) -> Result<()> {
    let mut errors = Vec::new();
    for entry in entries.iter().rev() {
        let result = (|| -> Result<()> {
            if entry.backup.exists() {
                if let Some(expected) = &entry.backup_sha256 {
                    if sha256_file(&entry.backup)? != *expected {
                        return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!(
                            "发布备份摘要不符: {}",
                            entry.backup.display()
                        ));
                    }
                }
                remove_path_result(&entry.target)?;
                std::fs::rename(&entry.backup, &entry.target).map_err(|e| {
                    XpkgError::new_categorized("E_ACTION_FAILED", "action", format!(
                        "恢复发布备份失败 {} -> {}: {}",
                        entry.backup.display(),
                        entry.target.display(),
                        e
                    ))
                })?;
            } else if entry.backup_ready {
                return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!("发布备份缺失: {}", entry.backup.display()));
            } else if !entry.had_target {
                remove_path_result(&entry.target)?;
            } else if !entry.target.exists() {
                return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!(
                    "发布原目标与备份均不存在: {}",
                    entry.target.display()
                ));
            }
            if let Some(parent) = entry.target.parent() {
                if parent.is_dir() {
                    crate::atomic_fs::fsync_dir(parent)?;
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            errors.push(error.message);
        }
    }
    if errors.is_empty() {
        Ok(())
    } else {
        crate::xpkg::err_categorized("E_ACTION_FAILED", "action", errors.join("\n"))
    }
}

fn cleanup_backups(entries: &[PublicationEntry]) {
    for entry in entries {
        remove_path_synced(&entry.backup);
    }
}

fn read_journal(path: &Path) -> Result<PublicationJournal> {
    let journal: PublicationJournal = serde_json::from_value(read_json(path)?)
        .map_err(|e| XpkgError::io_categorized("E_ACTION_FAILED", "action", &e, format!("发布日志损坏 {}: {}", path.display(), e)))?;
    if !crate::xpkg::spec_supported(&journal.spec) || journal.kind != "publication" {
        return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!("发布日志 spec/type 不符: {}", path.display()));
    }
    if !["publishing", "committed"].contains(&journal.state.as_str()) {
        return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!("发布日志状态非法: {}", path.display()));
    }
    Ok(journal)
}

fn process_start_time(pid: u32) -> Option<u64> {
    let text = std::fs::read_to_string(format!("/proc/{}/stat", pid)).ok()?;
    let end = text.rfind(')')?;
    let fields: Vec<&str> = text.get(end + 2..)?.split_whitespace().collect();
    fields.get(19)?.parse().ok()
}

fn journal_process_active(journal: &PublicationJournal) -> bool {
    let Some(current) = process_start_time(journal.pid) else {
        return false;
    };
    match journal.pid_start_time {
        Some(recorded) => recorded == current,
        None => true,
    }
}

fn recover_journal(path: &Path) -> Result<()> {
    let mut paths = std::collections::BTreeSet::from([path.to_path_buf()]);
    let mut pending = vec![path.to_path_buf()];
    let mut journals = Vec::new();
    while let Some(next) = pending.pop() {
        if !next.is_file() {
            continue;
        }
        let journal = read_journal(&next)?;
        if journal_process_active(&journal) {
            return Ok(());
        }
        for linked in &journal.links {
            if paths.insert(linked.clone()) {
                pending.push(linked.clone());
            }
        }
        journals.push(journal);
    }
    let committed = journals.iter().any(|journal| journal.state == "committed");
    let mut entries: Vec<PublicationEntry> = Vec::new();
    for journal in journals {
        for entry in journal.entries {
            if let Some(existing) = entries
                .iter_mut()
                .find(|existing| existing.target == entry.target)
            {
                if existing.backup != entry.backup {
                    return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!(
                        "同一发布目标的备份记录冲突: {}",
                        entry.target.display()
                    ));
                }
                existing.backup_ready |= entry.backup_ready;
                if existing.backup_sha256.is_none() {
                    existing.backup_sha256 = entry.backup_sha256;
                }
            } else {
                entries.push(entry);
            }
        }
    }
    if committed {
        cleanup_backups(&entries);
    } else {
        rollback_entries(&entries)?;
    }
    for linked in paths {
        let _ = std::fs::remove_file(linked);
    }
    Ok(())
}

pub fn recover_publications(workspace: &Path) -> Result<()> {
    let directory = publication_dir(workspace);
    if !directory.is_dir() {
        return Ok(());
    }
    let mut journals: Vec<PathBuf> = std::fs::read_dir(directory)
        .map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect();
    journals.sort();
    for journal in journals {
        recover_journal(&journal)?;
    }
    Ok(())
}

pub fn recover_publications_tree(workspace: &Path) -> Result<()> {
    recover_publications(workspace)?;
    if !workspace.is_dir() {
        return Ok(());
    }
    let directories: Vec<PathBuf> = walkdir::WalkDir::new(workspace)
        .follow_links(false)
        .into_iter()
        .flatten()
        .filter(|entry| entry.file_type().is_dir() && entry.file_name() == ".xpn-publications")
        .map(|entry| entry.into_path())
        .collect();
    for directory in directories {
        if let Some(parent) = directory.parent() {
            recover_publications(parent)?;
        }
    }
    Ok(())
}

fn recover_publications_for_path(path: &Path) -> Result<()> {
    let mut current = path.parent();
    while let Some(directory) = current {
        if publication_dir(directory).is_dir() {
            recover_publications(directory)?;
        }
        current = directory.parent();
    }
    Ok(())
}

pub fn ensure_no_publications_for_path(path: &Path) -> Result<()> {
    let mut current = path.parent();
    while let Some(directory) = current {
        let publications = publication_dir(directory);
        if publications.is_dir()
            && std::fs::read_dir(publications)
                .map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))?
                .flatten()
                .any(|entry| {
                    entry
                        .path()
                        .extension()
                        .is_some_and(|extension| extension == "json")
                })
        {
            return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!(
                "输入存在未完成的发布,请先通过正式修改命令恢复: {}",
                path.display()
            ));
        }
        current = directory.parent();
    }
    Ok(())
}

pub struct Publication {
    journal_path: PathBuf,
    journal: PublicationJournal,
    finished: bool,
}

impl Publication {
    fn save(&self) -> Result<()> {
        save_journal(&self.journal_path, &self.journal)?;
        for linked in &self.journal.links {
            save_journal(linked, &self.journal)?;
        }
        Ok(())
    }

    fn remove_journals(&self) {
        let _ = crate::atomic_fs::remove_file_synced(&self.journal_path);
        for linked in &self.journal.links {
            let _ = crate::atomic_fs::remove_file_synced(linked);
        }
    }

    pub fn protect(&mut self, targets: &[PathBuf]) -> Result<()> {
        let mut additions = Vec::new();
        for target in targets {
            if self
                .journal
                .entries
                .iter()
                .any(|entry| entry.target == *target)
                || additions
                    .iter()
                    .any(|entry: &PublicationEntry| entry.target == *target)
            {
                continue;
            }
            additions.push(PublicationEntry {
                had_target: target.exists(),
                backup: target.with_extension(format!("bak-{}", operation_id()?)),
                target: target.clone(),
                backup_ready: false,
                backup_sha256: None,
            });
        }
        if additions.is_empty() {
            return Ok(());
        }
        if !self.journal.links.contains(&self.journal_path) {
            self.journal.links.push(self.journal_path.clone());
        }
        for target in targets {
            if let Some(parent) = target.parent() {
                let linked = publication_dir(parent).join(
                    self.journal_path
                        .file_name()
                        .unwrap_or_default()
                        .to_string_lossy()
                        .to_string(),
                );
                if linked != self.journal_path && !self.journal.links.contains(&linked) {
                    self.journal.links.push(linked);
                }
            }
        }
        self.journal.entries.extend(additions.clone());
        self.save()?;
        for entry in additions {
            if let Some(parent) = entry.target.parent() {
                crate::atomic_fs::create_dir_all_synced(parent)?;
            }
            if entry.target.is_file() {
                crate::atomic_fs::copy_file_synced(&entry.target, &entry.backup)?;
                let digest = sha256_file(&entry.backup)?;
                let record = self
                    .journal
                    .entries
                    .iter_mut()
                    .find(|record| record.backup == entry.backup)
                    .unwrap();
                record.backup_ready = true;
                record.backup_sha256 = Some(digest);
                self.save()?;
            } else if entry.target.exists() {
                return crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!(
                    "受保护的发布目标不是普通文件: {}",
                    entry.target.display()
                ));
            }
        }
        Ok(())
    }

    pub fn commit(mut self) -> Result<()> {
        self.journal.state = "committed".to_string();
        self.save()?;
        cleanup_backups(&self.journal.entries);
        self.remove_journals();
        self.finished = true;
        Ok(())
    }

    fn rollback(&mut self) {
        if rollback_entries(&self.journal.entries).is_ok() {
            self.remove_journals();
        }
        self.finished = true;
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        if !self.finished {
            self.rollback();
        }
    }
}

pub fn publish_guard(workspace: &Path, files: &[(PathBuf, PathBuf)]) -> Result<Publication> {
    let directory = publication_dir(workspace);
    std::fs::create_dir_all(&directory).map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))?;
    let publication_id = operation_id()?;
    let journal_path = directory.join(format!("{}.json", publication_id));
    let entries: Vec<PublicationEntry> = files
        .iter()
        .map(|(_, target)| PublicationEntry {
            had_target: target.exists(),
            backup: target.with_extension(format!("bak-{}", publication_id)),
            target: target.clone(),
            backup_ready: false,
            backup_sha256: None,
        })
        .collect();
    let mut journal = PublicationJournal {
        spec: SPEC_VERSION.to_string(),
        kind: "publication".to_string(),
        state: "publishing".to_string(),
        pid: std::process::id(),
        pid_start_time: process_start_time(std::process::id()),
        entries,
        links: Vec::new(),
    };
    save_journal(&journal_path, &journal)?;
    let result = (|| -> Result<()> {
        for index in 0..journal.entries.len() {
            let target = journal.entries[index].target.clone();
            let backup = journal.entries[index].backup.clone();
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))?;
            }
            if target.exists() {
                std::fs::rename(&target, &backup).map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))?;
                if let Some(parent) = target.parent() {
                    crate::atomic_fs::fsync_dir(parent)?;
                }
                journal.entries[index].backup_ready = true;
                if backup.is_file() {
                    journal.entries[index].backup_sha256 = Some(sha256_file(&backup)?);
                }
                save_journal(&journal_path, &journal)?;
            }
        }
        for (temp, target) in files {
            std::fs::rename(temp, target).map_err(|e| XpkgError::from_io_error("E_ACTION_FAILED", "action", &e))?;
            if let Some(parent) = target.parent() {
                crate::atomic_fs::fsync_dir(parent)?;
            }
        }
        Ok(())
    })();
    match result {
        Ok(()) => Ok(Publication {
            journal_path,
            journal,
            finished: false,
        }),
        Err(error) => {
            let recovery = rollback_entries(&journal.entries);
            for (temp, _) in files {
                remove_path_synced(temp);
            }
            match recovery {
                Ok(()) => {
                    let _ = crate::atomic_fs::remove_file_synced(&journal_path);
                    Err(error)
                }
                Err(recovery) => crate::xpkg::err_categorized("E_ACTION_FAILED", "action", format!("{};{}", error, recovery)),
            }
        }
    }
}

pub fn publish(files: &[(PathBuf, PathBuf)]) -> Result<()> {
    let workspace = files
        .first()
        .and_then(|(_, target)| target.parent())
        .unwrap_or_else(|| Path::new("."));
    publish_guard(workspace, files)?.commit()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_state_io_rejects_symlink_below_root_but_allows_trusted_ancestors() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join(".xpn")).unwrap();

        let error = write_json_atomic(&root.join(".xpn/state.json"), &json!({"ok": true}))
            .unwrap_err();
        assert!(error.message.contains("符号链接") || error.message.contains("路径组件"), "{}", error.message);
        assert!(!outside.join("state.json").exists());

        std::fs::write(outside.join("state.json"), "{\"safe\":true}\n").unwrap();
        assert!(read_json(&root.join(".xpn/state.json")).is_err());
        assert_eq!(
            std::fs::read_to_string(outside.join("state.json")).unwrap(),
            "{\"safe\":true}\n"
        );

        // 负责人决策 5 A：可信根的祖先符号链接可解析；最终目标符号链接仍拒绝。
        let real = temp.path().join("real-parent");
        std::fs::create_dir_all(&real).unwrap();
        let ancestor = temp.path().join("ancestor-link");
        std::os::unix::fs::symlink(&real, &ancestor).unwrap();
        let output = ancestor.join("plan.json");
        write_json_atomic(&output, &json!({"ok": true})).unwrap();
        assert_eq!(read_json(&real.join("plan.json")).unwrap()["ok"], true);

        let victim = temp.path().join("victim.json");
        std::fs::write(&victim, "{\"keep\":true}\n").unwrap();
        let target_link = real.join("target-link.json");
        std::os::unix::fs::symlink(&victim, &target_link).unwrap();
        let error = write_json_atomic(&target_link, &json!({"ok": false})).unwrap_err();
        assert!(error.message.contains("符号链接"), "{}", error.message);
        assert_eq!(
            std::fs::read_to_string(&victim).unwrap(),
            "{\"keep\":true}\n"
        );
    }

    #[test]
    fn json_read_rejects_oversized_document_without_modifying_it() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("large.json");
        let size = crate::json_io::MAX_JSON_DOCUMENT_SIZE + 1;
        std::fs::write(&path, vec![b' '; size as usize]).unwrap();

        let error = read_json(&path).unwrap_err();
        assert!(error.message.contains("大小上限"), "{}", error.message);
        assert_eq!(std::fs::metadata(path).unwrap().len(), size);
    }

    #[test]
    fn json_copy_rejects_invalid_source_and_preserves_target() {
        let temp = tempfile::tempdir().unwrap();
        let source = temp.path().join("source.json");
        let target = temp.path().join("target.json");
        std::fs::write(&source, r#"{"value":1,"value":2}"#).unwrap();
        std::fs::write(&target, "{\"old\":true}\n").unwrap();

        assert!(copy_json_atomic(&source, &target).is_err());
        assert_eq!(std::fs::read_to_string(target).unwrap(), "{\"old\":true}\n");
    }

    #[test]
    fn json_write_rejects_oversized_document_and_preserves_target() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("target.json");
        std::fs::write(&path, "{\"old\":true}\n").unwrap();
        let oversized = "x".repeat(crate::json_io::MAX_JSON_DOCUMENT_SIZE as usize);

        let error = write_json_atomic(&path, &json!({"value": oversized})).unwrap_err();
        assert!(error.message.contains("大小上限"), "{}", error.message);
        assert_eq!(std::fs::read_to_string(path).unwrap(), "{\"old\":true}\n");
    }

    #[test]
    fn json_write_with_deferred_sync_publishes_valid_documents() {
        let temp = tempfile::tempdir().unwrap();
        let mut batch = crate::atomic_fs::DirectorySync::new();
        let first = temp.path().join("first.json");
        let second = temp.path().join("second.json");
        write_json_atomic_with_sync(&first, &json!({"value": 1}), Some(&mut batch)).unwrap();
        write_json_atomic_with_sync(&second, &json!({"value": 2}), Some(&mut batch)).unwrap();

        assert_eq!(read_json(&first).unwrap()["value"], 1);
        assert_eq!(read_json(&second).unwrap()["value"], 2);
        batch.sync_all().unwrap();
    }

    #[test]
    fn json_write_uses_state_mode_and_leaves_no_temporary_file() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join(".xpn/installed.json");
        write_json_atomic(&path, &json!({"generation": 0})).unwrap();
        write_json_atomic(&path, &json!({"generation": 1})).unwrap();

        assert_eq!(read_json(&path).unwrap()["generation"], 1);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-xpn-"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[test]
    fn structured_error_parses_coded_error_without_leaking_internal_prefix() {
        let coded = crate::xpkg::coded_err(
            "E_LOCK_BUSY",
            "lock",
            Some("install_root"),
            "另一个 xpn 进程正在处理此安装根",
        );
        let value = structured_error_from(&coded);
        assert_eq!(value["code"], "E_LOCK_BUSY");
        assert_eq!(value["category"], "lock");
        assert_eq!(value["field"], "install_root");
        assert_eq!(value["retryable"], true);
        assert_eq!(value["message"], "另一个 xpn 进程正在处理此安装根");
        assert!(!value["message"].as_str().unwrap().contains("XPN_ERR"));

        let action_lock = crate::xpkg::coded_err("E_ACTION_LOCK_BUSY", "lock", None, "正在执行");
        let value = structured_error_from(&action_lock);
        assert_eq!(value["code"], "E_ACTION_LOCK_BUSY");
        assert_eq!(value["retryable"], false);
        assert!(value.get("field").is_none());
    }

    #[test]
    fn structured_error_preserves_typed_permission_denied() {
        let error = crate::xpkg::coded_err(
            "E_PERMISSION_DENIED",
            "permission",
            Some("in"),
            "Permission denied (os error 13)",
        );
        let value = structured_error_from(&error);
        assert_eq!(value["code"], "E_PERMISSION_DENIED");
        assert_eq!(value["category"], "permission");
        assert_eq!(value["field"], "in");
        assert_eq!(value["retryable"], false);
    }

    #[test]
    fn operation_id_pre_epoch_returns_structured_clock_error() {
        let future = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let error = operation_id_from_epoch(std::time::SystemTime::now().duration_since(future)).unwrap_err();
        assert_eq!(error.code, "E_CLOCK_PRE_EPOCH");
        assert_eq!(error.category, "clock");
        assert!(!error.retryable);
        let value = structured_error_from(&error);
        assert_eq!(value["code"], "E_CLOCK_PRE_EPOCH");
        assert_eq!(value["category"], "clock");
    }
}
