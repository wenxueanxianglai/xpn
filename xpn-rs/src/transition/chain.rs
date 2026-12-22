//! Action Chain 加载与选择：读取已提交操作历史、解析归档 Plan、校验环境与材料。
//!
//! 依赖方向：chain → mod（共享类型与读取 helper）；不反向依赖 desired/validate/plan/execute。

use super::*;

pub(super) fn build_chain(db: &StateDb) -> Result<Vec<ChainNode>> {
    let ops_root = db.dir.join("operations");
    if !ops_root.is_dir() {
        return Err(unresolved("没有可撤销的成功安装操作".to_string()));
    }
    let mut dirs: Vec<PathBuf> = std::fs::read_dir(&ops_root)
        .map_err(|e| XpkgError::io_categorized("E_TRANSITION_FAILED", "transition", &e, format!("无法读取操作历史 {}: {}", ops_root.display(), e)))?
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join("transaction.json").is_file())
        .collect();
    let mut sequences = BTreeSet::new();
    for dir in &dirs {
        let Some(seq) = operation_sequence(dir) else {
            continue;
        };
        if seq == 0 {
            return Err(xpkg::coded_err(
                "E_HISTORY_SEQ_INVALID",
                "history",
                None,
                format!("history sequence 非法: {}", dir.display()),
            ));
        }
        if !sequences.insert(seq) {
            return Err(xpkg::coded_err(
                "E_HISTORY_SEQ_INVALID",
                "history",
                None,
                format!("history sequence 重复，拒绝撤销: {}", dir.display()),
            ));
        }
    }
    dirs.sort_by_key(|dir| operation_sequence(dir).unwrap_or(u64::MAX));
    let mut nodes = Vec::new();
    for dir in dirs {
        let transaction = read_json(&dir.join("transaction.json"))?;
        if transaction["status"].as_str() != Some("committed") {
            continue;
        }
        if !dir.join("plan.json").is_file() {
            return Err(unresolved(format!(
                "旧历史操作缺少 plan.json，按 D-UR-02 A 拒绝: {}",
                dir.display()
            )));
        }
        let plan = read_json(&dir.join("plan.json"))?;
        let result_path = dir.join("result.json");
        if !result_path.is_file() {
            return Err(missing(format!(
                "操作缺少 result.json: {}",
                dir.display()
            )));
        }
        let result = read_json(&result_path)?;
        let Some(chain) = result["outputs"]["action_chain"].as_object() else {
            return Err(unresolved(format!(
                "旧历史操作缺少 action_chain 元数据，按 D-UR-02 A 拒绝: {}",
                dir.display()
            )));
        };
        let operation = read_json(&dir.join("operation.json"))?;
        let id = dir
            .file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_default();
        let seq = operation["history_seq"]
            .as_u64()
            .ok_or_else(|| unresolved(format!("操作缺少 history_seq: {}", dir.display())))?;
        let plan_command = plan["command"].as_str().unwrap_or("").to_string();
        let node_type = chain
            .get("node_type")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| match plan_command.as_str() {
                "undo" => "UNDO".to_string(),
                "remove" => "REMOVE".to_string(),
                "install" => "INSTALL".to_string(),
                other => other.to_string(),
            });
        let effect_kinds = chain
            .get("effect_kinds")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>();
        let has_effect = chain
            .get("has_effect")
            .and_then(Value::as_bool)
            .unwrap_or(!effect_kinds.is_empty());
        let metadata_only = chain
            .get("metadata_only")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let lightweight_noop = chain
            .get("lightweight_noop")
            .and_then(Value::as_bool)
            .unwrap_or(node_type == "NOOP");
        let undo_of = chain
            .get("undo_of")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| result["outputs"]["undo_of"].as_str().map(str::to_string));
        let completed = transaction["completed"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>();
        let authorized_affected = chain
            .get("authorized_affected_instances")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect::<Vec<_>>();
        let state_before_path = dir.join("state.before.json");
        let state_after_path = dir.join("state.after.json");
        if !state_before_path.is_file() || !state_after_path.is_file() {
            return Err(missing(format!(
                "操作缺少 state 快照: {}",
                dir.display()
            )));
        }
        if let Some(expected) = result["outputs"]["sha256"].as_str() {
            let actual = sha256_file_hex(&state_after_path)?;
            if actual != expected {
                return Err(corrupt(format!(
                    "state.after.json 摘要与 result 不符: {}",
                    dir.display()
                )));
            }
        }
        let state_before = State::from_document(read_json(&state_before_path)?)?;
        let state_after = State::from_document(read_json(&state_after_path)?)?;
        let is_undo = plan_command == "undo" || node_type == "UNDO";
        let is_base = !lightweight_noop
            && !is_undo
            && matches!(plan_command.as_str(), "install" | "remove");
        nodes.push(ChainNode {
            id,
            seq,
            dir,
            plan_command,
            node_type,
            has_effect,
            effect_kinds,
            metadata_only,
            lightweight_noop,
            is_base,
            is_undo,
            undo_of,
            completed,
            plan,
            result,
            state_before,
            state_after,
            authorized_affected,
        });
    }
    if nodes.is_empty() {
        return Err(unresolved("没有可撤销的成功安装操作".to_string()));
    }
    Ok(nodes)
}

pub(super) fn operation_sequence(dir: &Path) -> Option<u64> {
    let path = dir.join("operation.json");
    let raw = std::fs::read(path).ok()?;
    let value = crate::json_io::parse_strict_json(&raw, "operation.json").ok()?;
    value["history_seq"].as_u64()
}

pub(super) fn parse_archive_json(raw: &[u8], label: &str) -> Result<Value> {
    crate::json_io::parse_strict_json(raw, label).map_err(corrupt)
}

pub(super) struct ChainSelection {
    pub(super) active: Vec<usize>,
    pub(super) target: Option<usize>,
}

pub(super) fn select_chain(nodes: &[ChainNode]) -> Result<ChainSelection> {
    let mut active: Vec<usize> = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        if node.is_base {
            active.push(index);
        } else if node.is_undo {
            let target_id = node
                .undo_of
                .as_deref()
                .ok_or_else(|| unresolved(format!("UNDO 节点缺少 undo_of: {}", node.id)))?;
            let position = active
                .iter()
                .position(|&idx| nodes[idx].id == target_id)
                .ok_or_else(|| {
                    unresolved(format!(
                        "UNDO 目标不在当前 active 链中: {}（节点 {}）",
                        target_id, node.id
                    ))
                })?;
            if !nodes[active[position]].has_effect {
                return Err(unresolved(format!(
                    "UNDO 目标不是可撤销 effectful base: {}",
                    target_id
                )));
            }
            active.remove(position);
        }
    }
    let target = active
        .iter()
        .rev()
        .copied()
        .find(|&idx| nodes[idx].has_effect);
    Ok(ChainSelection { active, target })
}

pub(super) fn load_plan_from_value(value: &Value) -> Result<Plan> {
    let declared = value["plan_digest"].as_str().unwrap_or("").to_string();
    let plan: Plan = serde_json::from_value(value.clone())
        .map_err(|e| corrupt(format!("归档 Plan 非法: {}", e)))?;
    plan.validate()
        .map_err(|e| corrupt(format!("归档 Plan 校验失败: {}", e)))?;
    let mut recomputed = plan.clone();
    recomputed
        .recompute_digest()
        .map_err(|e| corrupt(format!("归档 Plan 摘要计算失败: {}", e)))?;
    if recomputed.plan_digest != declared {
        return Err(corrupt(format!(
            "归档 Plan plan_digest 不符: 声明 {} 实际 {}",
            declared, recomputed.plan_digest
        )));
    }
    Ok(plan)
}

pub(super) fn validate_environments_value(value: &Value, dir: &Path) -> Result<()> {
    if value["spec"].as_str() != Some("xpn/4")
        || value["type"].as_str() != Some("environments")
        || value["environments"].as_object().is_none()
    {
        return Err(corrupt(format!(
            "归档 environments 结构非法（spec/type/environments）: {}",
            dir.display()
        )));
    }
    Ok(())
}

pub(super) fn load_install_material(db: &StateDb, node: &ChainNode) -> Result<InstallMaterial> {
    let input = node.dir.join("input");
    let manifest_path = node.dir.join("archive-manifest.json");
    let manifest = if manifest_path.is_file() {
        read_json(&manifest_path)?
    } else {
        return Err(missing(format!(
            "操作缺少 archive-manifest.json: {}",
            node.dir.display()
        )));
    };
    if manifest["type"] != "archive-manifest" {
        return Err(corrupt(format!(
            "archive-manifest type 非法: {}",
            node.dir.display()
        )));
    }
    let contract_path = input.join("contract.json");
    if !contract_path.is_file() {
        return Err(missing(format!(
            "操作缺少归档 Contract 原始字节: {}",
            node.dir.display()
        )));
    }
    let raw_contract = std::fs::read(&contract_path)
        .map_err(|e| corrupt(format!("无法读取归档 Contract: {}", e)))?;
    let contract_sha256 = xpkg::sha256_bytes(&raw_contract);
    if let Some(expected) = manifest["contract_sha256"].as_str() {
        if expected != contract_sha256 {
            return Err(corrupt(format!(
                "归档 Contract sha256 不符: 期望 {} 实际 {}",
                expected, contract_sha256
            )));
        }
    } else {
        return Err(corrupt(format!(
            "archive-manifest 缺少 contract_sha256: {}",
            node.dir.display()
        )));
    }
    let contract_value = parse_archive_json(&raw_contract, "归档 Contract")?;
    let mut contract: Contract = serde_json::from_value(contract_value)
        .map_err(|e| corrupt(format!("归档 Contract 非法: {}", e)))?;
    contract
        .validate()
        .map_err(|e| corrupt(format!("归档 Contract 校验失败: {}", e)))?;
    let stored_digest = contract.digest.clone();
    contract
        .recompute_digest()
        .map_err(|e| corrupt(format!("归档 Contract 摘要计算失败: {}", e)))?;
    if contract.digest != stored_digest {
        return Err(corrupt(format!(
            "归档 Contract digest 与内容不符: {} != {}",
            stored_digest, contract.digest
        )));
    }
    if let Some(expected) = manifest["contract_digest"].as_str() {
        if expected != contract.digest {
            return Err(corrupt(format!(
                "归档 Contract digest 与 manifest 不符: {} != {}",
                expected, contract.digest
            )));
        }
    }
    let profile_path = manifest["materials"]["profile"]
        .as_str()
        .map(|relative| node.dir.join(relative))
        .unwrap_or_else(|| input.join("xprofile.json"));
    let lock_path = manifest["materials"]["lock"]
        .as_str()
        .map(|relative| node.dir.join(relative))
        .unwrap_or_else(|| input.join("xp_lock.json"));
    if !profile_path.is_file() || !lock_path.is_file() {
        return Err(missing(format!(
            "操作缺少 profile/lock 重放材料: {}",
            node.dir.display()
        )));
    }
    let profile_raw = std::fs::read(&profile_path)
        .map_err(|e| corrupt(format!("无法读取归档 profile: {}", e)))?;
    let lock_raw = std::fs::read(&lock_path)
        .map_err(|e| corrupt(format!("无法读取归档 lock: {}", e)))?;
    if xpkg::sha256_bytes(&profile_raw) != contract.profile.sha256 {
        return Err(corrupt(format!(
            "归档 profile sha256 与 Contract 不符: {}",
            node.dir.display()
        )));
    }
    if contract.lock.sha256 != xpkg::sha256_bytes(&lock_raw) {
        return Err(corrupt(format!(
            "归档 lock sha256 与 Contract 不符: {}",
            node.dir.display()
        )));
    }
    let profile_json = parse_archive_json(&profile_raw, "归档 profile")?;
    if profile_json["spec"].as_str() != Some("xpn/4")
        || profile_json["type"].as_str() != Some("profile")
        || profile_json["name"].as_str().is_none()
    {
        return Err(corrupt(format!(
            "归档 profile 结构非法: {}",
            node.dir.display()
        )));
    }
    let lock_json = parse_archive_json(&lock_raw, "归档 lock")?;
    if lock_json["spec"].as_str() != Some("xpn/4")
        || lock_json["type"].as_str() != Some("lock")
    {
        return Err(corrupt(format!(
            "归档 lock 结构非法: {}",
            node.dir.display()
        )));
    }
    let environments_sha = manifest["environments_sha256"].as_str();
    let env_json = if let Some(relative) = manifest["materials"]["environments"].as_str() {
        let env_path = node.dir.join(relative);
        if !env_path.is_file() {
            return Err(missing(format!(
                "操作缺少归档 environments 材料: {}",
                node.dir.display()
            )));
        }
        let raw = std::fs::read(&env_path)
            .map_err(|e| corrupt(format!("无法读取归档 environments: {}", e)))?;
        let expected_sha = environments_sha.ok_or_else(|| {
            corrupt(format!(
                "archive-manifest 缺少 environments_sha256: {}",
                node.dir.display()
            ))
        })?;
        let actual_sha = xpkg::sha256_bytes(&raw);
        if expected_sha != actual_sha {
            return Err(corrupt(format!(
                "归档 environments sha256 不符: 期望 {} 实际 {}",
                expected_sha, actual_sha
            )));
        }
        let value = parse_archive_json(&raw, "归档 environments")?;
        validate_environments_value(&value, &node.dir)?;
        Some(value)
    } else if input.join("environments.json").is_file() {
        return Err(corrupt(format!(
            "归档存在 input/environments.json 但 archive-manifest 未绑定 materials.environments/environments_sha256: {}",
            node.dir.display()
        )));
    } else {
        None
    };
    let mut packages = BTreeMap::new();
    let manifest_packages = manifest["packages"].as_array().cloned().unwrap_or_default();
    for package in &contract.packages {
        let material_path = manifest_packages
            .iter()
            .find(|item| item["instance_id"].as_str() == Some(package.instance_id.as_str()))
            .or_else(|| {
                manifest_packages
                    .iter()
                    .find(|item| item["sha256"].as_str() == Some(package.sha256.as_str()))
            });
        let path = if let Some(item) = material_path {
            let relative = item["path"]
                .as_str()
                .ok_or_else(|| missing(format!("archive-manifest 包材料缺少 path: {}", package.instance_id)))?;
            db.dir.join(relative)
        } else {
            db.dir
                .join("package-store")
                .join(format!("{}.zxp", package.sha256))
        };
        if !path.is_file() {
            return Err(missing(format!(
                "重放缺少包材料 {}: {}",
                package.instance_id,
                path.display()
            )));
        }
        if sha256_file_hex(&path)? != package.sha256 {
            return Err(corrupt(format!(
                "重放包材料摘要不符: {}",
                package.instance_id
            )));
        }
        packages.insert(
            package.instance_id.clone(),
            PackageMaterial {
                path,
                sha256: package.sha256.clone(),
            },
        );
    }
    let mut packages_by_name = BTreeMap::new();
    for package in &contract.packages {
        packages_by_name.insert(package.name.clone(), package.instance_id.clone());
    }
    let mut state_after_packages = BTreeMap::new();
    for (id, info) in &node.state_after.packages {
        state_after_packages.insert(id.clone(), info.clone());
    }
    Ok(InstallMaterial {
        contract,
        contract_sha256,
        profile_json,
        lock_json,
        env_json,
        packages,
        packages_by_name,
        state_after: node.state_after.clone(),
        scope: match manifest.get("scope") {
            None | Some(Value::Null) => None,
            Some(Value::String(value)) => Some(value.clone()),
            Some(other) => {
                return Err(corrupt(format!(
                    "archive-manifest scope 必须是字符串或 null: {}",
                    other
                )))
            }
        },
    })
}

pub(super) fn load_remove_material(node: &ChainNode) -> Result<RemoveMaterial> {
    let plan = load_plan_from_value(&node.plan)?;
    if plan.command != "remove" {
        return Err(corrupt(format!(
            "REMOVE 节点 plan.command 非 remove: {}",
            node.id
        )));
    }
    let mut targets = BTreeSet::new();
    for action in &plan.actions {
        targets.insert(action.instance_id.clone());
    }
    Ok(RemoveMaterial { plan, targets })
}

