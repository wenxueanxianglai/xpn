//! Actual 状态与授权校验：读取 ownership/ledger、校验链解释与漂移、计算 undo/remove 授权。
//!
//! 依赖方向：validate → mod。

use super::*;

pub(super) fn actual_index(db: &StateDb, state: &State) -> Result<Value> {
    match crate::ownership::load_index_file(db)? {
        Some(index) => Ok(index),
        None if state.packages.is_empty() => Ok(crate::ownership::empty_index()),
        None => Err(xpkg::coded_err(
            "E_OWNERSHIP_INDEX_MISSING",
            "state",
            None,
            "ownership index 缺失；按 D-UR-06 拒绝静默重建",
        )),
    }
}

#[derive(Clone)]
pub(super) struct LedgerClaim {
    kind: String,
    sha256: Option<String>,
    mode: u64,
    uid: u64,
    gid: u64,
}

pub(super) fn ledger_claims(ledger: &Value) -> Result<BTreeMap<String, LedgerClaim>> {
    let root = PathBuf::from(ledger["root"].as_str().unwrap_or(""));
    let prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
    let mut claims = BTreeMap::new();
    for (relative, meta) in ledger["files"].as_object().into_iter().flatten() {
        let physical = crate::profile::physical_path(&root, prefix, relative)?;
        claims.insert(
            physical.to_string_lossy().to_string(),
            LedgerClaim {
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
        claims.insert(
            physical.to_string_lossy().to_string(),
            LedgerClaim {
                kind: "link".to_string(),
                sha256: target
                    .as_str()
                    .map(|text| sha256_text(text)),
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
        claims.insert(
            physical.to_string_lossy().to_string(),
            LedgerClaim {
                kind: "dir".to_string(),
                sha256: None,
                mode: directory["mode"].as_u64().unwrap_or(0),
                uid: directory["uid"].as_u64().unwrap_or(0),
                gid: directory["gid"].as_u64().unwrap_or(0),
            },
        );
    }
    Ok(claims)
}

pub(super) fn validate_claim_against_index(
    owner: &str,
    physical: &str,
    claim: &LedgerClaim,
    entry: &Value,
) -> Result<()> {
    if entry["kind"].as_str() != Some(claim.kind.as_str()) {
        return Err(unresolved(format!(
            "ownership 条目 kind 与 owner 账本不一致（D-UR-06 fail-closed）: {}: {} ledger={} index={}",
            owner,
            physical,
            claim.kind,
            entry["kind"]
        )));
    }
    match claim.kind.as_str() {
        "file" => {
            if entry["sha256"].as_str() != claim.sha256.as_deref() {
                return Err(unresolved(format!(
                    "ownership 条目 sha256 与 owner 账本不一致（D-UR-06 fail-closed）: {}: {}",
                    owner, physical
                )));
            }
            if entry["mode"].as_u64() != Some(claim.mode)
                || entry["uid"].as_u64() != Some(claim.uid)
                || entry["gid"].as_u64() != Some(claim.gid)
            {
                return Err(unresolved(format!(
                    "ownership 条目 mode/uid/gid 与 owner 账本不一致（D-UR-06 fail-closed）: {}: {}",
                    owner, physical
                )));
            }
        }
        "dir" => {
            if entry["mode"].as_u64() != Some(claim.mode)
                || entry["uid"].as_u64() != Some(claim.uid)
                || entry["gid"].as_u64() != Some(claim.gid)
            {
                return Err(unresolved(format!(
                    "ownership 目录条目 mode/uid/gid 与 owner 账本不一致（D-UR-06 fail-closed）: {}: {}",
                    owner, physical
                )));
            }
        }
        "link" => {
            if entry["sha256"].as_str() != claim.sha256.as_deref() {
                return Err(unresolved(format!(
                    "ownership 链接条目 target 摘要与 owner 账本不一致（D-UR-06 fail-closed）: {}: {}",
                    owner, physical
                )));
            }
        }
        _ => {}
    }
    Ok(())
}

pub(super) fn validate_actual_against_chain(
    db: &StateDb,
    actual: &State,
    current_desired: &Desired,
) -> Result<Value> {
    let index = actual_index(db, actual)?;
    let actual_ids: BTreeSet<String> = actual.packages.keys().cloned().collect();
    let desired_ids: BTreeSet<String> = current_desired.state.packages.keys().cloned().collect();
    if actual_ids != desired_ids {
        let extra: Vec<_> = actual_ids.difference(&desired_ids).cloned().collect();
        let missing: Vec<_> = desired_ids.difference(&actual_ids).cloned().collect();
        return Err(unresolved(format!(
            "当前状态与 Action Chain 重算结果不一致（未知/缺失实例）: 额外={:?} 缺失={:?}",
            extra, missing
        )));
    }
    let mut claims_by_instance: BTreeMap<String, BTreeMap<String, LedgerClaim>> = BTreeMap::new();
    for (id, info) in &actual.packages {
        let expected = current_desired
            .state
            .packages
            .get(id)
            .ok_or_else(|| unresolved(format!("链外未知实例: {}", id)))?;
        if info.name != expected.name
            || info.version != expected.version
            || info.build_id != expected.build_id
            || info.strategy != expected.strategy
            || info.sha256 != expected.sha256
        {
            return Err(unresolved(format!(
                "实例状态与 Action Chain 重算结果不一致: {}",
                id
            )));
        }
        let ledger = db.require_files_db(id)?;
        if let Some(expected_sha) = &info.ledger_sha256 {
            if ledger["ledger_sha256"].as_str() != Some(expected_sha.as_str()) {
                return Err(unresolved(format!(
                    "实例 ledger_sha256 与 State 不一致: {}",
                    id
                )));
            }
        }
        let claims = ledger_claims(&ledger)?;
        for physical in claims.keys() {
            if crate::ownership::entry(&index, physical).is_none() {
                return Err(unresolved(format!(
                    "ledger 路径缺少 ownership 记录（D-UR-06 fail-closed）: {}: {}",
                    id, physical
                )));
            }
        }
        claims_by_instance.insert(id.clone(), claims);
    }
    let paths = index["paths"]
        .as_object()
        .ok_or_else(|| unresolved("ownership index paths 非法".to_string()))?;
    for (physical, entry) in paths {
        let owners = entry["owners"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        if owners.is_empty() {
            return Err(unresolved(format!(
                "ownership 条目没有 owner: {}",
                physical
            )));
        }
        if owners.len() != 1 || entry["shared"].as_bool() != Some(false) {
            return Err(unresolved(format!(
                "ownership 条目不是单有效 owner（D-UR-07）: {} owners={:?}",
                physical, owners
            )));
        }
        for owner in owners {
            if !actual.packages.contains_key(owner) {
                return Err(unresolved(format!(
                    "ownership 包含链外/未知 owner {}: {}",
                    owner, physical
                )));
            }
            let claim = claims_by_instance
                .get(owner)
                .and_then(|claims| claims.get(physical))
                .ok_or_else(|| {
                    unresolved(format!(
                        "ownership owner 未在其账本声明该路径（D-UR-06 fail-closed）: {}: {}",
                        owner, physical
                    ))
                })?;
            validate_claim_against_index(owner, physical, claim, entry)?;
        }
    }
    Ok(index)
}

pub(super) fn ledger_managed_paths(ledger: &Value) -> Result<Vec<(String, String)>> {
    let root = PathBuf::from(ledger["root"].as_str().unwrap_or(""));
    let prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
    let mut out = Vec::new();
    for relative in ledger["files"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, _)| key)
        .chain(
            ledger["links"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(key, _)| key),
        )
    {
        let physical = crate::profile::physical_path(&root, prefix, relative)?;
        let kind = if ledger["files"].get(relative).is_some() {
            "file"
        } else {
            "link"
        };
        out.push((physical.to_string_lossy().to_string(), kind.to_string()));
    }
    for directory in ledger["directories"].as_array().into_iter().flatten() {
        let relative = directory["path"].as_str().unwrap_or("/");
        let physical = if relative == "/" {
            crate::profile::physical_prefix(&root, prefix)?
        } else {
            crate::profile::physical_path(&root, prefix, relative)?
        };
        out.push((physical.to_string_lossy().to_string(), "dir".to_string()));
    }
    Ok(out)
}

pub(super) struct Authorization {
    pub(super) source: String,
    pub(super) authorized_instances: Vec<String>,
}

pub(super) fn dependency_targets(info: &PkgInfo) -> BTreeSet<String> {
    info.dependencies
        .keys()
        .filter(|target| !target.starts_with("system:") && !target.contains("/system:"))
        .cloned()
        .collect()
}

pub(crate) fn newly_broken_between(before: &State, after: &State) -> Vec<String> {
    let before_broken = broken_instances(before);
    broken_instances(after)
        .difference(&before_broken)
        .cloned()
        .collect()
}

pub(super) fn broken_instances(state: &State) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    for (id, info) in &state.packages {
        if dependency_targets(info)
            .iter()
            .any(|target| !state.packages.contains_key(target))
        {
            result.insert(id.clone());
        }
    }
    result
}

pub(super) fn authorize_undo(
    nodes: &[ChainNode],
    active_ids: &BTreeSet<String>,
    current_desired: &Desired,
    new_desired: &Desired,
    allow_breaking: bool,
) -> Result<Authorization> {
    let before_broken = broken_instances(&current_desired.state);
    let after_broken = broken_instances(&new_desired.state);
    let newly_broken: Vec<String> = after_broken
        .difference(&before_broken)
        .cloned()
        .collect();
    if newly_broken.is_empty() {
        return Ok(Authorization {
            source: "none".to_string(),
            authorized_instances: Vec::new(),
        });
    }
    let needed: BTreeSet<String> = newly_broken.iter().cloned().collect();
    for node in nodes.iter().rev() {
        // 仅有效链节点：当前 active base 与已提交 UNDO 控制节点可作为授权证明。
        if !active_ids.contains(&node.id) && !node.is_undo {
            continue;
        }
        if node.authorized_affected.is_empty() {
            continue;
        }
        let provided: BTreeSet<String> = node.authorized_affected.iter().cloned().collect();
        if needed.is_subset(&provided) {
            return Ok(Authorization {
                source: format!("inherit:{}", node.id),
                authorized_instances: newly_broken,
            });
        }
    }
    if allow_breaking {
        return Ok(Authorization {
            source: "cli:allow_breaking_deps".to_string(),
            authorized_instances: newly_broken,
        });
    }
    Err(xpkg::coded_err(
        "E_AUTHORIZATION_REQUIRED",
        "authorization",
        Some("allow_breaking_deps"),
        format!(
            "UNDO 将破坏仍存在的依赖实例 {:?}；必须显式传入 --allow_breaking_deps",
            newly_broken
        ),
    ))
}

