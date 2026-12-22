//! 执行与对外入口：经既有 Transaction 提交 Transition，并提供 undo/remove 入口。
//!
//! 依赖方向：execute → plan/validate/desired/chain → mod；对外导出见 `transition::mod`。

use super::*;
use super::chain::*;
use super::desired::*;
use super::plan::*;
use super::validate::*;

fn execute_transition(
    db: &StateDb,
    transition: Transition,
    command: Option<&Value>,
    old_nodes: &[ChainNode],
    selection: &ChainSelection,
) -> Result<Vec<String>> {
    let (affected, _) = execute_transition_core(
        db,
        transition,
        command,
        old_nodes,
        selection,
        None,
    )?;
    Ok(affected)
}

fn execute_transition_core(
    db: &StateDb,
    transition: Transition,
    command: Option<&Value>,
    old_nodes: &[ChainNode],
    selection: &ChainSelection,
    remove: Option<RemoveExecutionMode>,
) -> Result<(Vec<String>, Option<RemoveExecutionOutcome>)> {
    let Transition {
        current_state,
        desired,
        authorization,
        target_id,
        active_chain,
        new_active_chain,
        index,
        plan,
        wires,
        removals,
        affected_instances,
        external_reused_dirs,
    } = transition;
    let mut remove_mode = remove;
    crate::xpkg::ensure_execution_time()?;
    let root = db.install_root().to_path_buf();
    let guard = crate::pathguard::PathGuard::new(&root)?;
    let tx_kind = if remove_mode.is_some() { "remove" } else { "undo" };
    let mut tx = crate::transaction::Transaction::begin_with_kind(db, &current_state, tx_kind)?;
    let tx_id = tx.id().to_string();
    // O0-01：remove 恢复选项在任何覆盖/删除/钩子/计划归档之前持久化，
    // 事务崩溃恢复严格读取并 fail-closed。
    if let Some(mode) = remove_mode.as_ref() {
        let kept: Vec<String> = mode
            .classifications
            .values()
            .flat_map(|class| class.kept.iter().cloned())
            .collect();
        let removed: Vec<String> = mode
            .classifications
            .values()
            .flat_map(|class| class.removed.iter().cloned())
            .collect();
        let directories: Vec<String> = mode
            .classifications
            .values()
            .flat_map(|class| class.directories.iter().cloned())
            .collect();
        let options = crate::transaction::RecoveryOptions {
            command: "remove".to_string(),
            caller: match mode.caller {
                RemoveCaller::Cli => "cli".to_string(),
                RemoveCaller::Apply => "apply".to_string(),
            },
            targets: mode.targets.iter().cloned().collect(),
            ordered: mode.ordered.clone(),
            kept,
            removed,
            directories,
            allow_breaking_deps: mode.force,
            purge_conffiles: mode.purge_conffiles,
        };
        tx.set_remove_recovery_options(&options)?;
    }
    let plan_value = serde_json::to_value(&plan)
        .map_err(|e| XpkgError::io_categorized("E_TRANSITION_FAILED", "transition", &e, format!("Transition Plan 序列化失败: {}", e)))?;
    tx.write_plan(&plan_value)?;
    let contract_sources: Vec<(String, PathBuf)> = if let Some(mode) = &remove_mode {
        match crate::transaction::origin_contracts_for_instances(db, &mode.targets) {
            Ok(sources) => sources,
            Err(error) => {
                return match tx.recover(db) {
                    Ok(()) => Err(error),
                    Err(recovery) => Err(XpkgError::new_categorized("E_TRANSITION_FAILED", "transition", format!(
                        "{}; 恢复失败: {}",
                        error.message, recovery.message
                    ))),
                };
            }
        }
    } else {
        let mut sources = Vec::new();
        for index in &selection.active {
            let Some(node) = old_nodes.get(*index) else {
                continue;
            };
            if node.plan_command != "install" {
                continue;
            }
            let path = node.dir.join("input").join("contract.json");
            if !path.is_file() {
                let error = missing(format!(
                    "UNDO 归档缺少 active install 节点 {} 的 Contract 原始字节: {}",
                    node.id,
                    node.dir.display()
                ));
                return match tx.recover(db) {
                    Ok(()) => Err(error),
                    Err(recovery) => Err(XpkgError::new_categorized("E_TRANSITION_FAILED", "transition", format!(
                        "{}; 恢复失败: {}",
                        error.message, recovery.message
                    ))),
                };
            }
            sources.push((node.id.clone(), path));
        }
        sources
    };
    if let Err(error) = tx.write_archive_manifest_with_contracts(&plan.plan_digest, &contract_sources)
    {
        return match tx.recover(db) {
            Ok(()) => Err(error),
            Err(recovery) => Err(XpkgError::new_categorized("E_TRANSITION_FAILED", "transition", format!(
                "{}; 恢复失败: {}",
                error.message, recovery.message
            ))),
        };
    }
    if let Some(command) = command {
        tx.set_command(command)?;
    }
    if let Some(signature) = remove_mode
        .as_ref()
        .and_then(|mode| mode.signature.as_ref())
    {
        tx.set_signature(signature)?;
    }

    // 旧实例备份/恢复记录准备（统一事务回滚）。
    let desired_ledgers: BTreeMap<String, Value> = desired
        .ledgers
        .iter()
        .map(|(id, ledger)| {
            let mut ledger = ledger.clone();
            ledger["operation_id"] = json!(tx_id);
            crate::persistence::finalize_ledger_digest(&mut ledger);
            (id.clone(), ledger)
        })
        .collect();
    let affected: BTreeSet<String> = affected_instances.iter().cloned().collect();
    let setup = (|| -> Result<BTreeMap<String, Value>> {
        // 记录将被覆盖/删除对象的原状，保证失败时事务可恢复（含 kept 残留文件）。
        for object in &wires {
            let path = Path::new(&object.physical);
            if path_lstat(path).is_some() {
                tx.record_overwrite(path, true)?;
            }
        }
        for path in &removals {
            let fs_path = Path::new(path);
            if path_lstat(fs_path).is_some() {
                tx.record_overwrite(fs_path, true)?;
            }
        }
        let mut prepared_new_files: BTreeMap<String, Value> = BTreeMap::new();
        for id in &affected {
            let strategy = desired
                .instances
                .get(id)
                .map(|def| {
                    if ["tar", "deb"].contains(&def.pkg_info.strategy.as_str()) {
                        def.pkg_info.strategy.clone()
                    } else {
                        def.spec.strategy.clone()
                    }
                })
                .or_else(|| current_state.packages.get(id).map(|info| info.strategy.clone()))
                .unwrap_or_else(|| "tar".to_string());
            let (new_root, new_prefix, new_files) = if let Some(ledger) = desired_ledgers.get(id) {
                (
                    PathBuf::from(ledger["root"].as_str().unwrap_or("")),
                    ledger["logical_prefix"].as_str().unwrap_or("/").to_string(),
                    ledger.clone(),
                )
            } else {
                let old_ledger = db.files_db(id)?;
                let mut empty = json!({
                    "spec": xpkg::SPEC_VERSION,
                    "type": "file-ledger",
                    "instance_id": id,
                    "root": root.to_string_lossy(),
                    "logical_prefix": old_ledger["logical_prefix"].as_str().unwrap_or("/"),
                    "physical_prefix": old_ledger["physical_prefix"].as_str().unwrap_or("/"),
                    "manager": old_ledger["manager"].as_str().unwrap_or("tar"),
                    "files": {},
                    "links": {},
                    "conffiles": {},
                    "directories": [],
                    "operation_id": tx_id,
                });
                empty["ledger_sha256"] = json!(crate::state::ledger_digest(&empty));
                (
                    root.clone(),
                    old_ledger["logical_prefix"].as_str().unwrap_or("/").to_string(),
                    empty,
                )
            };
            tx.prepare(
                db,
                id,
                "撤销",
                &strategy,
                &new_root,
                &new_prefix,
                new_files.clone(),
            )?;
            // Transaction meta 仅支持单个 inflight；准备后立即 finish_package，
            // 使全部 affected 实例进入 completed，失败时 recover 可恢复全部实例。
            tx.finish_package(db, id, new_files.clone())?;
            prepared_new_files.insert(id.clone(), new_files);
        }
        Ok(prepared_new_files)
    })();
    let prepared_new_files = match setup {
        Ok(value) => value,
        Err(error) => {
            return match tx.recover(db) {
                Ok(()) => Err(error),
                Err(recovery) => Err(XpkgError::new_categorized("E_TRANSITION_FAILED", "transition", format!(
                    "{}; 恢复失败: {}",
                    error, recovery
                ))),
            };
        }
    };

    let execution = (|| -> Result<()> {
        if let Some(mode) = remove_mode.as_ref() {
            for spec in &mode.hook_specs {
                crate::install::run_hook(
                    &spec.hook_dir.join("pre_remove"),
                    &spec.name,
                    &spec.version,
                    None,
                    &spec.prefix_arg,
                    "remove",
                    60,
                    false,
                )?;
            }
        }
        // D-UR-04/05：deb 策略实例在 UNDO 期间按 dpkg 既有语义同步维护者脚本
        // 与 dpkg 数据库（安装归档 .deb / 卸载当前 deb），其余文件仍按 Desired 对账。
        for id in &affected {
            let desired_deb = desired.instances.get(id);
            let current_info = current_state.packages.get(id);
            let current_deb = current_info.filter(|info| info.strategy == "deb");
            let desired_is_deb = desired_deb.is_some_and(|def| def.pkg_info.strategy == "deb");
            if desired_is_deb {
                let def = desired_deb.unwrap();
                let same_installed = current_deb.is_some_and(|info| {
                    info.strategy == def.pkg_info.strategy
                        && info.version == def.spec.version
                        && info.build_id == def.spec.build_id
                        && info.sha256 == Some(def.spec.sha256.clone())
                });
                if same_installed {
                    continue;
                }
                let safe = id.replace(['/', ':', '#'], "_");
                let mut candidates = Vec::new();
                candidates.push(
                    def.node_dir
                        .join("packages")
                        .join(format!("{}.new.deb", safe)),
                );
                if let Some(op_id) = def.pkg_info.operation_id.as_deref() {
                    candidates.push(
                        db.dir
                            .join("operations")
                            .join(op_id)
                            .join("packages")
                            .join(format!("{}.new.deb", safe)),
                    );
                }
                candidates.push(db.deb_path(id)?);
                let mut ops: Vec<PathBuf> = std::fs::read_dir(db.dir.join("operations"))
                    .into_iter()
                    .flatten()
                    .flatten()
                    .map(|entry| {
                        entry
                            .path()
                            .join("packages")
                            .join(format!("{}.new.deb", safe))
                    })
                    .collect();
                ops.sort_by(|left, right| right.cmp(left));
                candidates.extend(ops);
                let deb_path = candidates
                    .iter()
                    .find(|path| path.is_file())
                    .cloned()
                    .ok_or_else(|| missing(format!("UNDO deb 缺少归档 .deb 材料: {}", id)))?;
                crate::deb::install_deb_file(&deb_path, &root)?;
                crate::atomic_fs::sync_filesystem(&root)?;
                let cached = db.deb_path(id)?;
                if let Some(parent) = cached.parent() {
                    crate::atomic_fs::create_dir_all_synced_in(&root, parent)?;
                }
                crate::atomic_fs::copy_file_synced(&deb_path, &cached)?;
            } else if let Some(info) = current_deb {
                let ledger = db.files_db(id)?;
                let deb_name = ledger["deb_name"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| crate::deb::deb_name_for_instance(id));
                let _ = info;
                let purge_deb = remove_mode
                    .as_ref()
                    .is_some_and(|mode| mode.purge_conffiles);
                crate::deb::remove_deb(&deb_name, true, &root, purge_deb)?;
                crate::atomic_fs::sync_filesystem(&root)?;
                let cached = db.deb_path(id)?;
                if cached.is_file() {
                    crate::atomic_fs::remove_file_synced(&cached)?;
                }
            }
        }
        // 1) 删除 desired-absent 受管对象（先文件/链接，后目录由深到浅）。
        let mut removal_files: Vec<&String> = Vec::new();
        let mut removal_dirs: Vec<&String> = Vec::new();
        for path in &removals {
            let fs_path = Path::new(path);
            match path_lstat(fs_path) {
                None => {}
                Some(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                    removal_dirs.push(path)
                }
                Some(_) => removal_files.push(path),
            }
        }
        for path in removal_files {
            let checked = guard.check_removal(path)?;
            let checked_text = checked.to_string_lossy().to_string();
            if path_lstat(&checked).is_some() {
                crate::atomic_fs::remove_file_synced_in(&root, &checked)?;
            }
            let _ = checked_text;
        }
        removal_dirs.sort_by_key(|path| std::cmp::Reverse(Path::new(path).components().count()));
        for path in removal_dirs {
            let checked = guard.check_directory(path)?;
            if checked.is_dir() {
                match std::fs::read_dir(&checked) {
                    Ok(mut entries) => {
                        if entries.next().is_some() {
                            if remove_mode.is_some() {
                                continue;
                            }
                            return Err(occupied(
                                path,
                                format!("待删除目录非空，拒绝删除: {}", path),
                            ));
                        }
                    }
                    Err(error) => {
                        return Err(XpkgError::new_categorized("E_TRANSITION_FAILED", "transition", format!(
                            "无法读取待删除目录 {}: {}",
                            path, error
                        )))
                    }
                }
                crate::atomic_fs::remove_dir_if_empty_synced_in(&root, &checked)?;
            }
        }

        // 2) 写入/恢复目标对象：先目录，后文件/链接；按路径深度排序。
        let mut dir_writes: Vec<&DesiredObject> = wires
            .iter()
            .filter(|object| object.kind == "dir")
            .collect();
        dir_writes.sort_by_key(|object| object.physical.matches('/').count());
        for object in dir_writes {
            let physical = guard.check_directory(&object.physical)?;
            match path_lstat(&physical) {
                Some(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
                Some(meta) => {
                    if meta.file_type().is_symlink() {
                        crate::atomic_fs::remove_file_synced_in(&root, &physical)?;
                    } else if meta.is_file() {
                        crate::atomic_fs::remove_file_synced_in(&root, &physical)?;
                    } else if meta.is_dir() {
                        crate::atomic_fs::remove_dir_if_empty_synced_in(&root, &physical)?;
                    }
                    crate::atomic_fs::create_dir_all_synced_in(&root, &physical)?;
                }
                None => crate::atomic_fs::create_dir_all_synced_in(&root, &physical)?,
            }
            if object.relative != "/" {
                crate::atomic_fs::set_meta_in(
                    &root,
                    &physical,
                    object.mode,
                    object.uid,
                    object.gid,
                    None,
                )?;
            }
        }
        let mut file_writes: Vec<&DesiredObject> = wires
            .iter()
            .filter(|object| object.kind != "dir")
            .collect();
        file_writes.sort_by(|left, right| left.physical.cmp(&right.physical));
        for object in file_writes {
            let physical = guard.check_target(&object.physical)?;
            if let Some(parent) = physical.parent() {
                crate::atomic_fs::create_dir_all_synced_in(&root, parent)?;
            }
            if object.kind == "file" {
                let content = object
                    .content
                    .as_ref()
                    .ok_or_else(|| corrupt(format!("desired file 缺少内容描述: {}", object.physical)))?;
                let (bytes, sha) = materialize_content(content)?;
                if sha != object.sha256 {
                    return Err(corrupt(format!(
                        "恢复目标内容摘要与 Desired 不符: {}",
                        object.physical
                    )));
                }
                // 目标路径若为目录，必须是空的可删除目录。
                if let Some(meta) = path_lstat(&physical) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        check_dir_removable(
                            &physical,
                            &object.physical,
                            &removals.iter().cloned().collect(),
                            &desired.objects,
                        )?;
                        crate::atomic_fs::remove_dir_if_empty_synced_in(&root, &physical)?;
                    }
                }
                let parent = physical.parent().unwrap_or_else(|| Path::new("/"));
                let temp_name = format!(
                    ".xpn-transition-{}",
                    operation_id()?
                );
                let temp = parent.join(temp_name);
                crate::atomic_fs::write_file_synced_in(&root, &temp, &bytes)?;
                crate::atomic_fs::set_meta_in(
                    &root,
                    &temp,
                    object.mode,
                    object.uid,
                    object.gid,
                    Some(object.mtime),
                )?;
                if path_lstat(&physical)
                    .map(|meta| meta.is_dir() && !meta.file_type().is_symlink())
                    .unwrap_or(false)
                {
                    return Err(occupied(
                        &object.physical,
                        format!("目标路径是目录，无法写入文件: {}", object.physical),
                    ));
                }
                crate::atomic_fs::rename_in_root(&root, &temp, &physical)
                    .map_err(|e| XpkgError::io_categorized("E_TRANSITION_FAILED", "transition", &e, format!("无法写入 {}: {}", object.physical, e)))?;
                crate::atomic_fs::set_meta_in(
                    &root,
                    &physical,
                    object.mode,
                    object.uid,
                    object.gid,
                    Some(object.mtime),
                )?;
            } else if object.kind == "link" {
                let target = object
                    .target
                    .clone()
                    .ok_or_else(|| corrupt(format!("desired link 缺少 target: {}", object.physical)))?;
                if let Some(meta) = path_lstat(&physical) {
                    if meta.is_dir() && !meta.file_type().is_symlink() {
                        crate::atomic_fs::remove_dir_if_empty_synced_in(&root, &physical)?;
                    } else {
                        crate::atomic_fs::remove_file_synced_in(&root, &physical)?;
                    }
                }
                crate::atomic_fs::symlink_synced_in(&root, &physical, &target)
                    .map_err(|e| XpkgError::io_categorized("E_TRANSITION_FAILED", "transition", &e, format!("无法创建链接 {}: {}", object.physical, e)))?;
            }
        }

        if let Some(mode) = remove_mode.as_mut() {
            for spec in &mode.hook_specs {
                let post = spec.hook_dir.join("post_remove");
                let ran = crate::install::run_hook(
                    &post,
                    &spec.name,
                    &spec.version,
                    None,
                    &spec.prefix_arg,
                    "remove",
                    60,
                    true,
                )?;
                if !ran && post.is_file() {
                    mode.effects.entry(spec.instance_id.clone()).or_default().push(json!({
                        "kind": "hook",
                        "instance_id": spec.instance_id,
                        "trigger": "post_remove",
                        "paths": [],
                        "rolled_back": false,
                        "detail": "post_remove 钩子失败；外部副作用未回滚，卸载已完成",
                    }));
                }
            }
        }

        // 3) hooks 文件物化（不执行 hooks）；清理不再属于 active 实例的 hook 目录与陈旧 hook 文件。
        let mut expected_hooks: BTreeMap<PathBuf, BTreeSet<String>> = BTreeMap::new();
        for path in desired.hooks.keys() {
            let p = Path::new(path);
            if let (Some(parent), Some(name)) = (p.parent(), p.file_name()) {
                expected_hooks
                    .entry(parent.to_path_buf())
                    .or_default()
                    .insert(name.to_string_lossy().to_string());
            }
        }
        for dir in &desired.hook_dirs {
            let dir = Path::new(dir);
            if !dir.is_dir() {
                continue;
            }
            let expected = expected_hooks.get(dir).cloned().unwrap_or_default();
            for entry in std::fs::read_dir(dir).map_err(|e| {
                XpkgError::io_categorized("E_TRANSITION_FAILED", "transition", &e, format!("无法读取 hook 目录 {}: {}", dir.display(), e))
            })? {
                let entry = entry.map_err(|e| XpkgError::from_io_error("E_TRANSITION_FAILED", "transition", &e))?;
                let name = entry.file_name().to_string_lossy().to_string();
                if !expected.contains(&name) {
                    let path = entry.path();
                    if entry
                        .file_type()
                        .map(|kind| kind.is_dir())
                        .unwrap_or(false)
                    {
                        crate::atomic_fs::remove_dir_all_synced(&path)?;
                    } else {
                        crate::atomic_fs::remove_file_synced_in(&root, &path)?;
                    }
                }
            }
        }
        for (path, bytes) in &desired.hooks {
            let p = Path::new(path);
            if let Some(parent) = p.parent() {
                crate::atomic_fs::create_dir_all_synced_in(&root, parent)?;
            }
            crate::atomic_fs::write_file_synced_in(&root, p, bytes)?;
            let _ = crate::atomic_fs::set_meta_in(
                &root,
                p,
                0o700,
                unsafe { libc::geteuid() },
                unsafe { libc::getegid() },
                None,
            );
        }
        for (key, value) in &desired_ledgers {
            let _ = (key, value);
        }
        for id in current_state.packages.keys() {
            if desired.instances.contains_key(id) {
                continue;
            }
            if let Ok(ledger) = db.files_db(id) {
                if let Ok(prefix) = ledger["physical_prefix"]
                    .as_str()
                    .map(PathBuf::from)
                    .ok_or(())
                {
                    let _ = prefix;
                }
                let logical_prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
                if let Ok(prefix) = crate::profile::physical_prefix(&root, logical_prefix) {
                    if let Ok(hook_dir) = db.hook_dir(&prefix, id) {
                        if hook_dir.is_dir() {
                            crate::atomic_fs::remove_dir_all_synced(&hook_dir)?;
                        }
                    }
                }
            }
        }

        if let Some(mode) = remove_mode.as_ref() {
            for spec in &mode.hook_specs {
                if !spec.is_deb {
                    crate::xpkg::prune_empty_prefix_metadata(
                        &spec.prune_root,
                        &spec.prune_prefix,
                    )?;
                }
            }
        }

        // 4) 账本/ownership/state/catalog 写回。
        // 仅标记转换前已存在且未记账、被 Desired 复用的外部目录；转换中
        // 恢复/新建的 XPN 自有目录不得被误标为 external（否则后续无法清理）。
        for physical in &external_reused_dirs {
            crate::ownership::mark_external_dir(db, physical)?;
        }
        // 仅 affected 实例改写 ledger；非 affected 实例保留原 ledger 与
        // operation_id/ledger_sha256（避免失败时无备份的静默改写）。
        for id in &affected {
            if let Some(ledger) = desired_ledgers.get(id) {
                crate::persistence::save_ledger_ref(db, id, &ledger)?;
            }
        }
        for id in current_state.packages.keys() {
            if !desired_ledgers.contains_key(id) {
                crate::persistence::remove_ledger(db, id)?;
            }
        }
        // 目标 ownership index 从 Desired objects 重建（D-UR-07 统一模型，无 shared/carrier）。
        let mut new_paths = serde_json::Map::new();
        for object in desired.objects.values() {
            let mut object = object.clone();
            if object.kind == "dir" && path_lstat(Path::new(&object.physical)).is_some_and(|meta| meta.is_dir()) {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                if let Ok(meta) = std::fs::symlink_metadata(&object.physical) {
                    if object.relative == "/" {
                        object.mode = (meta.permissions().mode() & 0o7777) as u32;
                        object.uid = meta.uid();
                        object.gid = meta.gid();
                    }
                }
            }
            new_paths.insert(
                object.physical.clone(),
                json!({
                    "kind": object.kind,
                    "sha256": object.sha256,
                    "mode": object.mode,
                    "uid": object.uid,
                    "gid": object.gid,
                    "owners": [object.owner],
                    "shared": false,
                }),
            );
        }
        let new_index = json!({
            "spec": xpkg::SPEC_VERSION,
            "type": "file-ownership",
            "paths": new_paths,
        });
        crate::persistence::save_ownership_index(db, &new_index)?;
        if desired.catalog_touched || db.dir.join("environments.json").is_file() {
            let catalog_value = json!({
                "spec": "xpn/4",
                "type": "environments",
                "environments": desired.catalog,
            });
            crate::atomic_fs::create_dir_all_synced(&db.dir)?;
            crate::persistence::save_environments_catalog(db, &catalog_value)?;
        }

        // 5) 受影响实例已在 prepare 后进入 completed；非 affected 实例不改写。
        let _ = &prepared_new_files;
        // 6) 构建最终 State（PkgInfo/ledger_sha/operation_id/metadata）。
        let mut final_state = desired.state.clone();
        for (id, info) in final_state.packages.iter_mut() {
            if affected.contains(id) {
                info.operation_id = Some(tx_id.clone());
                info.ledger_sha256 = desired_ledgers
                    .get(id)
                    .and_then(|ledger| ledger["ledger_sha256"].as_str().map(str::to_string));
            } else if let Some(current) = current_state.packages.get(id) {
                info.operation_id = current.operation_id.clone();
                info.ledger_sha256 = current.ledger_sha256.clone();
            }
        }
        crate::install::recompute_broken(&mut final_state);
        db.stamp_commit_state(&mut final_state)?;
        crate::persistence::save_state(db, &final_state)?;
        Ok(())
    })();
    if let Err(error) = execution {
        return match tx.recover(db) {
            Ok(()) => Err(error),
            Err(recovery) => Err(XpkgError::new_categorized("E_TRANSITION_FAILED", "transition", format!(
                "{}; 恢复失败: {}",
                error, recovery
            ))),
        };
    }
    let final_state = db.load()?;
    let mut effect_kinds: Vec<String> = Vec::new();
    let package_changed = current_state.packages.len() != desired.state.packages.len()
        || current_state.packages.keys().any(|id| {
            desired.state.packages.get(id).is_none_or(|new| {
                let old = &current_state.packages[id];
                old.name != new.name
                    || old.version != new.version
                    || old.build_id != new.build_id
                    || old.strategy != new.strategy
                    || old.sha256 != new.sha256
                    || old.dependencies != new.dependencies
                    || old.status != new.status
            })
        });
    if package_changed {
        effect_kinds.push("packages".to_string());
    }
    if !wires.is_empty() || !removals.is_empty() {
        effect_kinds.push("files".to_string());
    }
    if current_state.environment_bindings != desired.state.environment_bindings {
        effect_kinds.push("bindings".to_string());
    }
    let binding_instance_ids: Vec<String> = current_state
        .environment_bindings
        .keys()
        .chain(desired.state.environment_bindings.keys())
        .filter(|id| {
            current_state.environment_bindings.get(*id)
                != desired.state.environment_bindings.get(*id)
        })
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let (outputs, remove_outcome) = if let Some(mode) = remove_mode.as_ref() {
        let newly_broken = newly_broken_between(&current_state, &final_state);
        let mut removed: Vec<String> = mode
            .classifications
            .values()
            .flat_map(|class| class.removed.iter().cloned())
            .collect();
        removed.sort();
        removed.dedup();
        let mut kept: Vec<String> = mode
            .classifications
            .values()
            .flat_map(|class| class.kept.iter().cloned())
            .collect();
        kept.sort();
        kept.dedup();
        let effects: Vec<Value> = mode
            .ordered
            .iter()
            .filter_map(|id| mode.effects.get(id))
            .flatten()
            .cloned()
            .collect();
        let auth_source = match mode.caller {
            RemoveCaller::Cli => {
                if mode.force { "remove_cli" } else { "not_required" }
            }
            RemoveCaller::Apply => {
                if mode.force { "apply_cli" } else { "not_required" }
            }
        };
        let action_chain = json!({
            "authorized_affected_instances": newly_broken,
            "authorization_source": if newly_broken.is_empty() {
                "none"
            } else if mode.force {
                "cli:allow_breaking_deps"
            } else {
                "none"
            },
        });
        let outputs = match mode.caller {
            RemoveCaller::Cli => json!({
                "removed": removed.clone(),
                "kept": kept.clone(),
                "allow_breaking_deps": mode.force,
                "authorization_source": auth_source,
                "external_effects": effects.clone(),
                "action_chain": action_chain,
            }),
            RemoveCaller::Apply => json!({
                "kept": kept.clone(),
                "allow_breaking_deps": mode.force,
                "authorization_source": auth_source,
                "external_effects": effects.clone(),
                "action_chain": action_chain,
            }),
        };
        let mut by_instance = BTreeMap::new();
        for id in &mode.ordered {
            let class = mode.classifications.get(id);
            let mut removed_i = class.map(|value| value.removed.clone()).unwrap_or_default();
            let mut kept_i = class.map(|value| value.kept.clone()).unwrap_or_default();
            removed_i.sort();
            kept_i.sort();
            by_instance.insert(
                id.clone(),
                RemoveInstanceOutcome {
                    removed: removed_i,
                    kept: kept_i,
                    external_effects: mode.effects.get(id).cloned().unwrap_or_default(),
                },
            );
        }
        (
            outputs,
            Some(RemoveExecutionOutcome {
                removed,
                kept,
                external_effects: effects,
                by_instance,
            }),
        )
    } else {
        (
            json!({
                "undo_of": target_id,
                "allow_breaking_deps": authorization.source == "cli:allow_breaking_deps",
                "authorization_source": authorization.source,
                "authorized_affected_instances": authorization.authorized_instances,
                "action_chain": {
                    "node_type": "UNDO",
                    "command": "undo",
                    "undo_of": target_id,
                    "target_base_operate_id": target_id,
                    "has_effect": true,
                    "effect_kinds": effect_kinds,
                    "metadata_only": false,
                    "lightweight_noop": false,
                    "binding_instance_ids": binding_instance_ids,
                    "effective_instance_ids": affected_instances.clone(),
                    "authorized_affected_instances": authorization.authorized_instances,
                    "authorization_source": authorization.source,
                    "active_chain_after": new_active_chain,
                    "previous_active_chain": active_chain,
                }
            }),
            None,
        )
    };
    tx.set_extra_outputs(outputs);
    let _ = (&index, old_nodes, selection);
    tx.commit(&final_state, db)?;
    Ok((affected_instances, remove_outcome))
}

fn remove_hook_specs(
    db: &StateDb,
    state: &State,
    ordered: &[String],
) -> Result<Vec<RemoveHookSpec>> {
    let fallback_root = db.install_root().to_path_buf();
    let mut specs = Vec::new();
    for id in ordered {
        let Some(info) = state.packages.get(id) else {
            continue;
        };
        let ledger = db.require_files_db(id)?;
        let root = PathBuf::from(
            ledger["root"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| fallback_root.to_string_lossy().to_string()),
        );
        let logical_prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
        let prefix = logical_prefix.trim_start_matches('/').to_string();
        let hook_root = root.join(&prefix);
        let is_deb = info.strategy == "deb";
        let hook_dir = if is_deb {
            db.deb_hook_dir(&hook_root, id)?
        } else {
            db.hook_dir(&hook_root, id)?
        };
        specs.push(RemoveHookSpec {
            instance_id: id.clone(),
            name: info.name.clone(),
            version: info.version.clone(),
            prefix_arg: format!("/{}", prefix),
            hook_dir,
            prune_root: root,
            prune_prefix: prefix,
            is_deb,
        });
    }
    Ok(specs)
}

pub(crate) fn execute_remove_transition(
    db: &StateDb,
    input: RemoveExecutionInput,
) -> Result<RemoveExecutionOutcome> {
    crate::xpkg::ensure_execution_time()?;
    let RemoveExecutionInput {
        plan,
        state,
        targets,
        ordered,
        classifications,
        purge_conffiles,
        force,
        caller,
        command,
        signature,
    } = input;
    let mut nodes = build_chain(db)?;
    let selection = select_chain(&nodes)?;
    let current_desired = recompute_desired(db, &nodes, &selection.active)?;
    let index = validate_actual_against_chain(db, &state, &current_desired)?;
    let plan_value = serde_json::to_value(&plan)
        .map_err(|e| XpkgError::io_categorized("E_TRANSITION_FAILED", "transition", &e, format!("Remove Plan 序列化失败: {}", e)))?;
    let synthetic_index = nodes.len();
    nodes.push(ChainNode {
        id: "pending-remove".to_string(),
        seq: u64::MAX,
        dir: db.dir.clone(),
        plan_command: "remove".to_string(),
        node_type: "REMOVE".to_string(),
        has_effect: true,
        effect_kinds: vec!["packages".to_string(), "files".to_string()],
        metadata_only: false,
        lightweight_noop: false,
        is_base: true,
        is_undo: false,
        undo_of: None,
        completed: Vec::new(),
        plan: plan_value,
        result: json!({}),
        state_before: state.clone(),
        state_after: State::default(),
        authorized_affected: Vec::new(),
    });
    let mut new_active = selection.active.clone();
    new_active.push(synthetic_index);
    let mut desired = recompute_desired(db, &nodes, &new_active)?;
    // 普通 remove 保留既有 release/profile/baseline/strategy_history 档案语义；
    // 后续 UNDO 仍会从 active chain 从链起点重算并恢复/回退这些元数据。
    desired.state.release = state.release.clone();
    desired.state.profile = state.profile.clone();
    desired.state.baseline = state.baseline.clone();
    desired.state.strategy_history = state.strategy_history.clone();

    let root = db.install_root().to_path_buf();
    let mut target_claimed: BTreeSet<String> = BTreeSet::new();
    for id in &targets {
        let ledger = db.require_files_db(id)?;
        for (physical, _) in ledger_managed_paths(&ledger)? {
            target_claimed.insert(physical);
        }
        let ledger_root = PathBuf::from(
            ledger["root"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| root.to_string_lossy().to_string()),
        );
        let prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
        for relative in ledger["conffiles"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, _)| key)
        {
            if let Ok(path) = crate::profile::physical_path(&ledger_root, prefix, relative) {
                target_claimed.insert(path.to_string_lossy().to_string());
            }
        }
    }
    let mut wires = Vec::new();
    for (physical, object) in &desired.objects {
        if !target_claimed.contains(physical) {
            continue;
        }
        if object_needs_write(Path::new(physical), object)? {
            wires.push(object.clone());
        }
    }
    let mut removal_set: BTreeSet<String> = BTreeSet::new();
    for id in &ordered {
        if state
            .packages
            .get(id)
            .is_some_and(|info| info.strategy == "deb")
        {
            continue;
        }
        if let Some(class) = classifications.get(id) {
            for path in class.removed.iter().chain(class.directories.iter()) {
                if !desired.objects.contains_key(path) {
                    removal_set.insert(path.clone());
                }
            }
        }
    }
    let removals: Vec<String> = removal_set.into_iter().collect();
    let hook_specs = remove_hook_specs(db, &state, &ordered)?;
    let mode = RemoveExecutionMode {
        targets: targets.clone(),
        ordered: ordered.clone(),
        classifications,
        purge_conffiles,
        force,
        caller,
        signature,
        hook_specs,
        effects: BTreeMap::new(),
    };
    let affected_instances: Vec<String> = targets.iter().cloned().collect();
    let transition = Transition {
        current_state: state,
        desired,
        authorization: Authorization {
            source: "none".to_string(),
            authorized_instances: Vec::new(),
        },
        target_id: String::new(),
        active_chain: Vec::new(),
        new_active_chain: Vec::new(),
        index,
        plan,
        wires,
        removals,
        affected_instances,
        external_reused_dirs: Vec::new(),
    };
    let (_, outcome) = execute_transition_core(
        db,
        transition,
        command.as_ref(),
        &[],
        &ChainSelection {
            active: Vec::new(),
            target: None,
        },
        Some(mode),
    )?;
    outcome.ok_or_else(|| {
        XpkgError::new_categorized(
            "E_TRANSITION_FAILED",
            "transition",
            "remove transition 未产生执行结果".to_string(),
        )
    })
}

pub fn plan_undo_at(db: &StateDb, allow_breaking_deps: bool) -> Result<Value> {
    let nodes = build_chain(db)?;
    let selection = select_chain(&nodes)?;
    let transition = build_transition(db, &nodes, &selection, allow_breaking_deps)?;
    serde_json::to_value(transition.plan)
        .map_err(|e| XpkgError::io_categorized("E_TRANSITION_FAILED", "transition", &e, format!("Transition Plan 序列化失败: {}", e)))
}

pub fn undo_last(
    db: &StateDb,
    command: Option<&Value>,
    allow_breaking_deps: bool,
) -> Result<Vec<String>> {
    crate::xpkg::ensure_execution_time()?;
    let nodes = build_chain(db)?;
    let selection = select_chain(&nodes)?;
    let transition = build_transition(db, &nodes, &selection, allow_breaking_deps)?;
    execute_transition(db, transition, command, &nodes, &selection)
}
