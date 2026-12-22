//! apply：外部计划是“请求”，执行动作必须来自按可信 contract + 当前 state
//! 重新派生的 canonical actions（PD-011 / OWNER-DECISION-003）。

use crate::contract::{self, Contract, PackageSpec};
use crate::deployment_plan::{self, Action, Plan};
use crate::pathguard::PathGuard;
use crate::state::{PkgInfo, StateDb};
use crate::xpkg::{self, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub fn run_apply(
    plan_path: &Path,
    media: Option<&Path>,
    allow_breaking_deps: bool,
) -> Result<Value> {
    let external = load_plan_external(plan_path)?;
    crate::xpkg::ensure_execution_time()?;
    let root = PathBuf::from(&external.install_root);
    crate::pathguard::reject_root_install(&root)?;
    let db = StateDb::at(&root);
    let guard = PathGuard::new(&root)?;
    if external.command == "remove" {
        // REV-008：remove 不创建状态目录；没有既有状态直接拒绝。
        if !db.dir.is_dir() {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                "安装根没有可卸载状态，拒绝创建: {}",
                db.dir.display()
            ));
        }
        // 负责人决策 §2.2：先获取互斥锁，失败立即拒绝、不等待。
        let (_state_lock, _) = crate::transaction::lock_recover(&db)?;
        if !db.has_state() {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                "安装根没有可卸载状态，拒绝创建: {}",
                db.dir.display()
            ));
        }
        // CLI-007：remove 计划必须声明 target；按 target 闭包重新派生并严格比较，
        // 不允许把计划扩大为整根删除，也不接受无 target 的全实例计划。
        let target = external
            .target
            .clone()
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", "remove 计划缺少 target".to_string()))?;
        let targets = crate::install::remove_target_set(&db, &target)?;
        let state_before_remove = db.load()?;
        let breaking = state_before_remove.packages.iter().any(|(id, info)| {
            !targets.contains(id)
                && info.dependencies.keys().any(|dependency| {
                    targets.contains(dependency)
                        && !dependency.starts_with("system:")
                        && !dependency.contains("/system:")
                })
        });
        if breaking && !allow_breaking_deps {
            return Err(xpkg::coded_err(
                "E_AUTHORIZATION_REQUIRED",
                "authorization",
                Some("allow_breaking_deps"),
                format!(
                    "卸载 {} 会破坏仍存在的反向依赖；Apply 必须显式传入 --allow_breaking_deps",
                    target
                ),
            ));
        }
        let purge = external
            .actions
            .iter()
            .flat_map(|action| action.conffiles.iter())
            .any(|conffile| conffile.action == "purge");
        let derived = deployment_plan::build_remove_for(
            &root,
            &db,
            Some(&targets),
            purge,
            Some(&target),
        )?;
        verify_plan_matches(&external, &derived, true)?;
        return execute_remove(&derived, &db, allow_breaking_deps);
    }
    if external.command == "undo" {
        if !db.dir.is_dir() {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "没有可撤销的成功安装操作".to_string());
        }
        let (_state_lock, _) = crate::transaction::lock_recover(&db)?;
        if !db.has_state() {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "没有可撤销的成功安装操作".to_string());
        }
        let derived_value = crate::transition::plan_undo_at(&db, allow_breaking_deps)
            .map_err(|error| xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &error, format!("派生结果不一致: {}", error)))?;
        let derived: Plan = serde_json::from_value(derived_value)
            .map_err(|error| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &error))?;
        verify_plan_matches(&external, &derived, true)?;
        let restored = crate::transition::undo_last(&db, None, allow_breaking_deps)?;
        return Ok(json!({
            "spec": xpkg::SPEC_VERSION,
            "type": "apply-result",
            "command": "apply",
            "install_root": external.install_root,
            "revision": db.revision()?,
            "actions": restored.into_iter().map(|instance_id| json!({
                "instance_id": instance_id, "action": "restore",
            })).collect::<Vec<_>>(),
            "external_effects": [],
            "warnings": [],
        }));
    }
    if external.command != "install" {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
            "apply 暂只支持 install/remove/undo 计划: {}",
            external.command
        ));
    }
    let media = media.ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", "install 计划需要 --media".to_string()))?;
    // TrustGate 必须先于状态目录、部署锁、recover 与任何 state 读取。
    let gate = crate::trustgate::TrustGate::from_env()?;
    let verified = gate.open(media)?;
    let overrides = strategy_overrides(&external);
    // 负责人决策 §2.2：开始处理 install_root 时先尝试获取进程级互斥锁；
    // 已有状态目录时在任何 state 读取之前获取，失败立即拒绝。
    let mut state_lock = None;
    let mut recovered = false;
    if db.dir.is_dir() {
        let (lock, pending) = crate::transaction::lock_recover(&db)?;
        state_lock = Some(lock);
        recovered = pending;
    }
    if state_lock.is_none() {
        // 新根只读预检：篡改计划/前置条件失败发生在创建 `.xpn` 之前。
        let preliminary = deployment_plan::derive_install(
            &verified,
            &root,
            &db,
            &overrides,
        )?;
        verify_plan_matches(&external, &preliminary, true)?;
        validate_plan_preconditions(&preliminary, &guard)?;
        db.ensure_dir()?;
        let (lock, pending) = crate::transaction::lock_recover(&db)?;
        state_lock = Some(lock);
        recovered = pending;
    }
    let _state_lock = state_lock;
    // 持锁后按最新状态重新派生，不沿用获锁前读取的过期状态。
    let derived = deployment_plan::derive_install(
        &verified,
        &root,
        &db,
        &overrides,
    )?;
    verify_plan_matches(&external, &derived, false)?;
    if !recovered {
        validate_plan_preconditions_after_lock(&derived, &guard, &root)?;
    }
    execute_install(&derived, &verified, &db, &guard, None, true, None)
}

/// install_with_contract 已持锁并 recover；执行内存中的同一 Plan，不读盘。
pub(crate) fn run_apply_verified(
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
    db: &StateDb,
    check_preconditions: bool,
    parent_operate_id: Option<&str>,
) -> Result<Value> {
    if plan.command != "install" {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
            "apply 暂只支持 install/remove 计划: {}",
            plan.command
        ));
    }
    let guard = PathGuard::new(install_root(plan))?;
    if check_preconditions {
        validate_plan_preconditions(plan, &guard)?;
    }
    execute_install(plan, verified, db, &guard, None, true, parent_operate_id)
}

/// 单实例 install：只执行 target action，不要求全局 revision/state 未变
/// （OWNER-DECISION-006）。安全绑定、介质/contract 校验、锁与事务仍然完整。
pub(crate) fn run_apply_verified_scoped(
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
    db: &StateDb,
    target: &str,
    action_preconditions: bool,
    check_global_state: bool,
) -> Result<Value> {
    if plan.command != "install" {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!("install 只支持 install 计划: {}", plan.command));
    }
    let guard = PathGuard::new(install_root(plan))?;
    if action_preconditions {
        let action = plan
            .actions
            .iter()
            .find(|action| action.instance_id == target)
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!("计划中不存在目标实例: {}", target)))?;
        for precondition in &action.preconditions.paths {
            validate_precondition(precondition, &guard)?;
        }
    }
    execute_install(
        plan,
        verified,
        db,
        &guard,
        Some(target),
        check_global_state,
        None,
    )
}

pub(crate) fn install_root(plan: &Plan) -> &Path {
    Path::new(&plan.install_root)
}

/// 外部计划中每个实例的显式策略选择。派生时复用同一选择，其余字段必须完全一致。
pub(crate) fn strategy_overrides(plan: &Plan) -> BTreeMap<String, String> {
    let mut overrides = BTreeMap::new();
    for action in &plan.actions {
        if ["tar", "deb"].contains(&action.strategy.as_str()) {
            overrides.insert(action.instance_id.clone(), action.strategy.clone());
            overrides.insert(action.name.clone(), action.strategy.clone());
        }
    }
    overrides
}

/// 外部 plan：AD-031/OWNER-DECISION-003 下 plan 签名不是执行门禁；
/// sidecar 存在且策略未禁用时仍完整验证，缺失不因 required 失败。
pub(crate) fn load_plan_external_request(
    plan_path: &Path,
) -> Result<crate::deployment_plan::ValidatedPlanRequest> {
    let request = crate::deployment_plan::ValidatedPlanRequest::load(plan_path)?;
    let trust = crate::sign::load_trust(None)?;
    let signature_path = request.path.with_extension("json.sig");
    if signature_path.is_file() && trust.plan_signature.mode != "none" {
        let envelope = crate::sign::read_envelope(&signature_path)?;
        crate::sign::verify_plan(&request.path, &envelope, &trust)?;
    }
    Ok(request)
}

pub(crate) fn load_plan_external(plan_path: &Path) -> Result<Plan> {
    load_plan_external_request(plan_path).map(|request| request.plan)
}

pub(crate) fn plan_mismatch_error(error: crate::deployment_plan::PlanComparisonError) -> xpkg::XpkgError {
    xpkg::XpkgError::new_categorized(
        "E_APPLY_FAILED",
        "apply",
        format!("外部计划与 contract+state 的派生结果不一致: {}", error),
    )
}

/// PD-011：外部计划的内容必须与可信派生结果一致；执行使用派生结果。
/// O2-02：统一委托 deployment_plan::compare_plans（apply/install/stage 共用）。
pub(crate) fn verify_plan_matches(
    external: &Plan,
    derived: &Plan,
    include_paths: bool,
) -> Result<()> {
    let policy = if include_paths {
        crate::deployment_plan::PlanComparisonPolicy::Full
    } else {
        crate::deployment_plan::PlanComparisonPolicy::IgnorePreconditionPaths
    };
    crate::deployment_plan::compare_plans(external, derived, policy)
        .map_err(plan_mismatch_error)
}

pub(crate) fn validate_plan_binding(
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
) -> Result<()> {
    verified.require_contract()?;
    let contract_sha256 = verified.contract_sha256()?;
    let expected = plan
        .contract
        .as_ref()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", "计划缺少 contract".to_string()))?;
    if expected.sha256 != contract_sha256 {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "契约摘要与计划不符".to_string());
    }
    let deployment_id = plan
        .deployment_id
        .as_deref()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", "计划缺少 deployment_id".to_string()))?;
    if deployment_id != verified.deployment_key() {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "介质 deployment_id 与计划不符".to_string());
    }
    if let Some(planned_sha256) = plan
        .media
        .as_ref()
        .and_then(|media| media.sha256.as_deref())
    {
        if Some(planned_sha256) != verified.media_sha256() {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "介质摘要与计划不符".to_string());
        }
    }
    let contract = verified.contract()?;
    let packages: BTreeMap<&str, &crate::contract::PackageSpec> = contract
        .packages
        .iter()
        .map(|package| (package.instance_id.as_str(), package))
        .collect();
    for action in &plan.actions {
        let Some(package) = packages.get(action.instance_id.as_str()) else {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                "计划 action 不在契约中: {}",
                action.instance_id
            ));
        };
        if action.build_environment_sha256 != package.build_environment_sha256 {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                "计划 action {} 的 build_environment_sha256 与契约不一致（C-DEC-04）",
                action.instance_id
            ));
        }
    }
    Ok(())
}

/// 文件系统前置条件属于“部署计划验证”，必须在执行写入之前完成。
pub(crate) fn validate_action_preconditions(action: &Action, guard: &PathGuard) -> Result<()> {
    for precondition in &action.preconditions.paths {
        validate_precondition(precondition, guard)?;
    }
    Ok(())
}

pub(crate) fn validate_plan_preconditions(plan: &Plan, guard: &PathGuard) -> Result<()> {
    for precondition in &plan.preconditions.paths {
        validate_precondition(precondition, guard)?;
    }
    for action in &plan.actions {
        for precondition in &action.preconditions.paths {
            validate_precondition(precondition, guard)?;
        }
    }
    Ok(())
}

/// 锁/恢复后重新观测前置条件；唯一例外是创建 `.xpn` 必然创建的 install_root 自身。
/// 其他所有目标路径必须与计划观测一致，缩小“预检到执行”之间的 TOCTOU 窗口。
pub(crate) fn validate_plan_preconditions_after_lock(
    plan: &Plan,
    guard: &PathGuard,
    install_root: &Path,
) -> Result<()> {
    for precondition in &plan.preconditions.paths {
        validate_precondition_after_lock(precondition, guard, install_root)?;
    }
    for action in &plan.actions {
        for precondition in &action.preconditions.paths {
            validate_precondition_after_lock(precondition, guard, install_root)?;
        }
    }
    Ok(())
}

fn validate_precondition_after_lock(
    precondition: &deployment_plan::PreconditionPath,
    guard: &PathGuard,
    install_root: &Path,
) -> Result<()> {
    let checked = guard.check_target(&precondition.path)?;
    let (kind, expected) = deployment_plan::inspect_path(&checked.to_string_lossy())?;
    if checked == install_root
        && kind == "dir"
        && precondition.kind == "absent"
        && precondition.expected == "absent"
    {
        // 状态目录创建使 install_root 从 absent 变成 dir；这是本命令自身的
        // 元数据副作用，不是外部篡改。
        return Ok(());
    }
    if kind != precondition.kind || expected != precondition.expected {
        return crate::xpkg::err_categorized_fail_closed("E_APPLY_FAILED", "apply", format!(
            "precondition 不满足: {} 期望 {}:{} 实际 {}:{}",
            precondition.path, precondition.kind, precondition.expected, kind, expected
        ));
    }
    Ok(())
}

fn validate_precondition(
    precondition: &deployment_plan::PreconditionPath,
    guard: &PathGuard,
) -> Result<()> {
    let checked = guard.check_target(&precondition.path)?;
    let (kind, expected) = deployment_plan::inspect_path(&checked.to_string_lossy())?;
    if kind != precondition.kind || expected != precondition.expected {
        return crate::xpkg::err_categorized_fail_closed("E_APPLY_FAILED", "apply", format!(
            "precondition 不满足: {} 期望 {}:{} 实际 {}:{}",
            precondition.path, precondition.kind, precondition.expected, kind, expected
        ));
    }
    Ok(())
}

pub(crate) fn probe_names(verified: &crate::trustgate::VerifiedMedia, db: &StateDb) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for root in [Some(verified.root()), Some(db.dir.as_path())]
        .into_iter()
        .flatten()
    {
        if !root.join("environments.json").is_file() {
            continue;
        }
        if let Ok(catalog) = crate::index::read_environments_catalog(root) {
            for (key, definition) in catalog {
                names.insert(key);
                if let Some(name) = definition["name"].as_str() {
                    names.insert(name.to_string());
                }
            }
        }
    }
    names
}

fn verification_scope(plan: &Plan, scope: Option<&str>) -> BTreeSet<String> {
    plan.actions
        .iter()
        .filter(|action| scope.is_none_or(|scope| action.instance_id == scope))
        .map(|action| action.instance_id.clone())
        .collect()
}

pub(crate) fn verification_document(
    kind: &str,
    operation_id: &str,
    scope: &BTreeSet<String>,
    report: Value,
) -> Value {
    json!({
        "spec": xpkg::SPEC_VERSION,
        "type": kind,
        "operate_id": operation_id,
        "instances": scope.iter().collect::<Vec<_>>(),
        "report": report,
    })
}

pub(crate) fn require_candidate_verification(
    db: &StateDb,
    state: &crate::state::State,
    scope: &BTreeSet<String>,
    operation_id: &str,
) -> Result<()> {
    let report = crate::install::candidate_integrity_report(db, state, Some(scope))?;
    let document = verification_document("pre-commit-check", operation_id, scope, report.clone());
    crate::action::write_json_atomic(
        &db.dir.join("operations").join(operation_id).join("pre-commit-check.json"),
        &document,
    )?;
    let status = report["summary"]["status"].as_str().unwrap_or("corrupt");
    if status != "complete" {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!("提交前安装校验未通过: {}", status));
    }
    Ok(())
}

pub(crate) fn final_verification_warnings(
    db: &StateDb,
    install_root: &Path,
    scope: &BTreeSet<String>,
    operation_id: &str,
) -> Vec<String> {
    let mut warnings = Vec::new();
    let report = match crate::install::integrity_report(
        install_root,
        None,
        Some(scope),
        false,
        false,
    ) {
        Ok(report) => report,
        Err(error) => {
            warnings.push(format!("最终安装检查执行失败: {}", error));
            return warnings;
        }
    };
    let status = report["summary"]["status"].as_str().unwrap_or("corrupt");
    let document = verification_document("final-check", operation_id, scope, report.clone());
    if let Err(error) = crate::action::write_json_atomic(
        &db.dir.join("operations").join(operation_id).join("final-check.json"),
        &document,
    ) {
        warnings.push(format!("最终检查报告持久化失败: {}", error));
    }
    if status != "complete" {
        warnings.push(format!("提交后最终检查发现安装漂移: {}", status));
    }
    warnings
}

fn execute_install(
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
    db: &StateDb,
    guard: &PathGuard,
    scope: Option<&str>,
    check_global_state: bool,
    parent_operate_id: Option<&str>,
) -> Result<Value> {
    crate::xpkg::ensure_execution_time()?;
    validate_plan_binding(plan, verified)?;
    if check_global_state
        && (db.revision()? != plan.preconditions.state_revision
            || db.state_sha256()? != plan.preconditions.state_sha256)
    {
        return crate::xpkg::err_categorized_fail_closed("E_APPLY_FAILED", "apply", "状态已变化；请重新生成计划".to_string());
    }

    let mut state = db.load()?;
    let authorization = crate::rollback::InstallAuthorization::from_verified(verified)?;
    authorization.enforce(&state)?;

    // 已稳定实例的依赖目标必须存在；本次计划会安装/替换的实例除外。
    let pending: BTreeSet<String> = plan
        .actions
        .iter()
        .map(|action| action.instance_id.clone())
        .collect();
    state.validate_settled_dependency_references(&pending)?;

    let scoped_actions: Vec<&Action> = plan
        .actions
        .iter()
        .filter(|action| scope.is_none_or(|scope| action.instance_id == scope))
        .collect();
    if scoped_actions.is_empty() {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!("计划中不存在目标实例: {}", scope.unwrap_or("")));
    }
    let verification_instances = verification_scope(plan, scope);
    let scoped_bindings = deployment_plan::scoped_environment_bindings(plan, scope);
    // IOD-011/GAP-IMPL-01：全部动作 skip 且无业务/元数据变化时，不建事务、
    // 不写状态、不递增 revision/generation。
    let mut noop_skip = false;
    let mut metadata_only = false;
    let mut binding_only = false;
    if scoped_actions.iter().all(|action| action.action == "skip") {
        let mut candidate = state.clone();
        apply_media_metadata_fields(&mut candidate, verified, plan, scope)?;
        for binding in scoped_bindings
            .as_object()
            .into_iter()
            .flatten()
            .map(|(_, value)| value)
        {
            if let Some(id) = binding["instance_id"].as_str() {
                candidate
                    .environment_bindings
                    .insert(id.to_string(), binding.clone());
            }
        }
        authorization.record(&mut candidate);
        let catalog_changed = catalog_would_change(verified, db)?;
        let metadata_changed = candidate.release != state.release
            || candidate.profile != state.profile
            || candidate.baseline != state.baseline
            || candidate.strategy_history != state.strategy_history
            || catalog_changed;
        let bindings_changed = candidate.environment_bindings != state.environment_bindings;
        let files_changed = crate::install::candidate_integrity_report(
            db,
            &state,
            Some(&verification_instances),
        )?
        .pointer("/summary/status")
        .and_then(Value::as_str)
            != Some("complete");
        if !metadata_changed && !bindings_changed && !files_changed {
            // D-UR-09：轻量 no-op 节点（完整 Plan/档案，state/revision 不变，非 Undo 目标）。
            noop_skip = true;
        } else if bindings_changed && !files_changed && candidate.packages == state.packages {
            // D-UR-09：packages 无变化但 bindings 变化 -> binding-only 正式可 Undo 节点。
            binding_only = true;
        } else if metadata_changed && !bindings_changed && !files_changed {
            metadata_only = true;
        }
    }
    let binding_instance_ids: Vec<String> = scoped_bindings
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(id, value)| {
            (state.environment_bindings.get(id) != Some(value)).then(|| id.clone())
        })
        .collect();
    let root = PathBuf::from(&plan.install_root);
    let operation_kind = if noop_skip { "noop" } else { "install" };
    let mut tx = crate::transaction::Transaction::begin_with_kind(db, &state, operation_kind)?;
    // history 记录实际验签身份，而不是 subject 自报字段（stage8）。
    if let Some(signature) = verified.signature() {
        tx.set_signature(signature)?;
    }
    tx.set_trust_audit(&verified.trust_audit())?;
    let tx_id = tx.id().to_string();
    if let Err(error) = persist_operation_input(verified, db, &tx_id, &plan.plan_digest, scope) {
        return match tx.recover(db) {
            Ok(()) => Err(error),
            Err(recover_error) => Err(crate::xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!(
                "{}; 恢复失败: {}",
                error, recover_error
            ))),
        };
    }
    let staging_root = if root == Path::new("/") {
        // 根安装可能把状态放在另一文件系统；staging 必须靠近实际目标以保留
        // rename 语义。非根安装统一使用 install_root/.xpn。
        let staging_base = scoped_actions
            .iter()
            .find(|action| action.action != "skip")
            .map(|action| PathBuf::from(&action.physical_prefix))
            .unwrap_or_else(|| root.clone());
        guard.check_directory(
            &staging_base
                .join(".xpn")
                .join("operations")
                .join(&tx_id)
                .join("staging")
                .to_string_lossy(),
        )?
    } else {
        guard.check_directory(
            &db.dir
                .join("operations")
                .join(&tx_id)
                .join("staging")
                .to_string_lossy(),
        )?
    };
    crate::atomic_fs::create_dir_all_synced(&staging_root)?;
    let plan_value = serde_json::to_value(plan).map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
    tx.write_plan(&plan_value)?;
    if noop_skip || metadata_only || binding_only {
        let mut kinds = Vec::new();
        if binding_only {
            kinds.push("bindings".to_string());
        }
        tx.set_extra_outputs(json!({
            "action_chain": {
                "node_type": if noop_skip { "NOOP" } else { "INSTALL" },
                "has_effect": binding_only,
                "effect_kinds": kinds,
                "metadata_only": metadata_only,
                "lightweight_noop": noop_skip,
                "binding_instance_ids": binding_instance_ids,
                "effective_instance_ids": scoped_actions.iter()
                    .filter(|action| action.action != "skip")
                    .map(|action| action.instance_id.clone())
                    .collect::<Vec<_>>(),
            }
        }));
    }
    let mut applied = Vec::new();
    let mut hook_log = Vec::new();
    let (dependencies, ranges) = crate::preflight::state_dependencies(verified.root(), &state)
        .map_err(xpkg::XpkgError::preflight_error)?;
    let build_configs = crate::preflight::build_configs(verified.root())
        .map_err(xpkg::XpkgError::preflight_error)?;
    let probe_names = probe_names(verified, db);
    let outcome = run_actions(
        plan,
        verified,
        &root,
        &staging_root,
        db,
        &mut tx,
        &mut state,
        &mut applied,
        guard,
        &mut hook_log,
        &dependencies,
        &ranges,
        &build_configs,
        &probe_names,
        scope,
    );
    match outcome {
        Ok(()) => {
            let prepared = (|| -> Result<Value> {
                if noop_skip {
                    require_candidate_verification(db, &state, &verification_instances, &tx_id)?;
                    // no-op 轻量历史：不写业务状态、不递增 generation/revision。
                    return install_success_pointer(db, &tx_id, parent_operate_id);
                }
                apply_media_metadata(&mut state, verified, plan, db, scope)?;
                authorization.record(&mut state);
                crate::install::recompute_broken(&mut state);
                db.stamp_commit_state(&mut state)?;
                require_candidate_verification(db, &state, &verification_instances, &tx_id)?;
                crate::persistence::save_state(db, &state)?;
                install_success_pointer(db, &tx_id, parent_operate_id)
            })();
            match prepared {
                Ok(pointer) => tx.commit_with_success(
                    &state,
                    db,
                    &db.dir.join("successful-install.json"),
                    pointer,
                )?,
                Err(error) => {
                    if let Err(recovery) = tx.recover(db) {
                        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!("{};恢复失败: {}", error, recovery));
                    }
                    return Err(error);
                }
            }
        }
        Err(error) => {
            let (external_effects, warnings) = summarize_hooks(&hook_log);
            tx.set_extra_outputs(json!({"external_effects": external_effects}));
            let error = if hook_log.is_empty() {
                error
            } else {
                let path = db.dir.join("operations").join(&tx_id).join("hooks.json");
                match crate::action::write_json_atomic(&path, &json!(hook_log)) {
                    Ok(()) => error,
                    Err(log_error) => xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!(
                        "{};hook 日志持久化失败: {}",
                        error, log_error
                    )),
                }
            };
            for warning in warnings {
                crate::info!("  警告: {}", warning);
            }
            if let Err(recovery) = tx.recover(db) {
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!("{};恢复失败: {}", error, recovery));
            }
            return Err(error);
        }
    }
    run_post_commit_hooks(
        &scoped_actions,
        plan,
        verified,
        &root,
        &staging_root,
        &mut hook_log,
        guard,
    );
    // 只有成功提交后才持久化 hook 脚本；失败/回滚不留下新的 hook 状态。
    // 提交之后不再让持久化失败反转已提交的事务，只记录警告。
    let mut post_commit_warnings = Vec::new();
    if let Err(error) = persist_hooks(plan, verified, db, guard) {
        post_commit_warnings.push(format!("hook 脚本持久化失败: {}", error));
    }
    post_commit_warnings.extend(final_verification_warnings(
        db,
        &root,
        &verification_instances,
        &tx_id,
    ));
    if !hook_log.is_empty() {
        let path = db.dir.join("operations").join(&tx_id).join("hooks.json");
        if let Err(error) = crate::action::write_json_atomic(&path, &json!(hook_log)) {
            post_commit_warnings.push(format!("hook 日志持久化失败: {}", error));
        }
    }
    let (external_effects, mut warnings) = summarize_hooks(&hook_log);
    warnings.extend(post_commit_warnings);
    if !warnings.is_empty() {
        let update = (|| -> Result<()> {
            let path = db.dir.join("operations").join(&tx_id).join("result.json");
            let mut result = crate::action::read_json(&path)?;
            result["status"] = json!("success_with_warnings");
            result["external_effects"] = json!(external_effects.clone());
            crate::action::write_json_atomic(&path, &result)
        })();
        if let Err(error) = update {
            // 提交后告警状态持久化失败不得反转已提交事务或把 operation 标为 failed。
            warnings.push(format!("结果告警状态持久化失败: {}", error));
        }
    }
    for warning in &warnings {
        crate::info!("  警告: {}", warning);
    }
    let _ = std::fs::remove_dir_all(&staging_root);
    Ok(json!({
        "spec": "xpn/4",
        "type": "apply-result",
        "command": "apply",
        "install_root": plan.install_root,
        "revision": db.revision()?,
        "actions": applied,
        "external_effects": external_effects,
        "warnings": warnings,
    }))
}

/// 把 hook 执行日志折算为协议对象：越界写属于外部副作用，失败/越界按策略进入警告。
fn summarize_hooks(hook_log: &[Value]) -> (Vec<Value>, Vec<String>) {
    let mut effects = Vec::new();
    let mut warnings = Vec::new();
    for entry in hook_log {
        let instance_id = entry["instance_id"].as_str().unwrap_or("");
        let trigger = entry["trigger"].as_str().unwrap_or("");
        let violations = entry["violations"].as_array().cloned().unwrap_or_default();
        if !violations.is_empty() {
            let paths: Vec<Value> = violations
                .iter()
                .filter_map(|violation| violation["path"].as_str().map(|path| json!(path)))
                .collect();
            effects.push(json!({
                "kind": "hook_purity_violation",
                "instance_id": instance_id,
                "trigger": trigger,
                "paths": paths,
                "rolled_back": false,
                "detail": entry["member"].as_str().unwrap_or(""),
            }));
            warnings.push(format!(
                "hook {} {} 检测到 {} 处越界写入",
                trigger,
                instance_id,
                violations.len()
            ));
        }
        if entry["success"].as_bool() == Some(false) {
            effects.push(json!({
                "kind": "hook",
                "instance_id": instance_id,
                "trigger": trigger,
                "paths": [],
                "rolled_back": false,
                "detail": entry["error"].as_str().or_else(|| entry["member"].as_str()).unwrap_or(""),
            }));
            warnings.push(format!("hook {} {} 执行失败", trigger, instance_id));
        }
    }
    (effects, warnings)
}

fn execute_remove(plan: &Plan, db: &StateDb, allow_breaking_deps: bool) -> Result<Value> {
    crate::xpkg::ensure_execution_time()?;
    if db.revision()? != plan.preconditions.state_revision
        || db.state_sha256()? != plan.preconditions.state_sha256
    {
        return crate::xpkg::err_categorized_fail_closed("E_APPLY_FAILED", "apply", "状态已变化；请重新生成计划".to_string());
    }
    let state = db.load()?;
    let targets: BTreeSet<String> = plan
        .actions
        .iter()
        .map(|action| action.instance_id.clone())
        .collect();
    let root = PathBuf::from(&plan.install_root);
    let purge = plan
        .actions
        .iter()
        .flat_map(|action| action.conffiles.iter())
        .any(|conffile| conffile.action == "purge");
    let context = crate::install::remove_owner_context(db, &state, &targets)?;
    let mut classifications = BTreeMap::new();
    for action in &plan.actions {
        let (removed, kept, directories) = crate::install::classify_remove_instance(
            db,
            &root,
            &action.instance_id,
            purge,
            &context,
        )?;
        classifications.insert(
            action.instance_id.clone(),
            crate::transition::RemoveClassification {
                removed: removed
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
                kept: kept
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
                directories: directories
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
            },
        );
    }
    let ordered: Vec<String> = targets.iter().cloned().collect();
    let signature = crate::install::inherited_media_signature(db, &state, &ordered);
    let outcome = crate::transition::execute_remove_transition(
        db,
        crate::transition::RemoveExecutionInput {
            plan: plan.clone(),
            state,
            targets,
            ordered,
            classifications,
            purge_conffiles: purge,
            force: allow_breaking_deps,
            caller: crate::transition::RemoveCaller::Apply,
            command: None,
            signature,
        },
    )?;
    let mut applied = Vec::new();
    for action in &plan.actions {
        let empty = crate::transition::RemoveInstanceOutcome {
            removed: Vec::new(),
            kept: Vec::new(),
            external_effects: Vec::new(),
        };
        let item = outcome.by_instance.get(&action.instance_id).unwrap_or(&empty);
        applied.push(json!({
            "instance_id": action.instance_id,
            "action": "remove",
            "removed": item.removed,
            "kept": item.kept,
            "external_effects": item.external_effects,
        }));
    }
    Ok(json!({
        "spec": "xpn/4",
        "type": "apply-result",
        "command": "apply",
        "install_root": plan.install_root,
        "revision": db.revision()?,
        "actions": applied,
        "external_effects": outcome.external_effects,
        "warnings": [],
    }))
}

/// 安装成功后把介质 release/profile/基线/策略历史写入状态（list/show/graph 依赖）。
fn apply_media_metadata(
    state: &mut crate::state::State,
    verified: &crate::trustgate::VerifiedMedia,
    plan: &Plan,
    db: &StateDb,
    scope: Option<&str>,
) -> Result<()> {
    merge_environment_catalog(verified, db)?;
    apply_media_metadata_fields(state, verified, plan, scope)
}

fn apply_media_metadata_fields(
    state: &mut crate::state::State,
    verified: &crate::trustgate::VerifiedMedia,
    plan: &Plan,
    scope: Option<&str>,
) -> Result<()> {
    let lock_path = verified.root().join("xp_lock.json");
    if !lock_path.is_file() {
        return Ok(());
    }
    let lock: Value = crate::action::read_json(&lock_path)?;
    let Some(release) = lock.get("release").filter(|value| value.is_object()) else {
        return Ok(());
    };
    state.release = Some(release.clone());
    let profile_path = verified.root().join("xprofile.json");
    let profile = if profile_path.is_file() {
        crate::action::read_json(&profile_path)?
    } else {
        json!({})
    };
    let contract_profile = verified
        .contract()
        .map(|contract| contract.profile.clone())
        .unwrap_or(crate::contract::ProfileRef {
            name: String::new(),
            sha256: "0".repeat(64),
        });
    state.profile = Some(json!({
        "name": contract_profile.name,
        "sha256": contract_profile.sha256,
        "rootdir": profile["rootdir"].as_str().unwrap_or("/"),
        "default_strategy": profile["default_strategy"].as_str().unwrap_or("tar"),
    }));
    for action in plan
        .actions
        .iter()
        .filter(|action| scope.is_none_or(|scope| action.instance_id == scope))
    {
        state
            .baseline
            .insert(action.instance_id.clone(), action.version.clone());
    }
    let release_name = release["name"].as_str().unwrap_or("");
    let release_version = release["version"].as_str().unwrap_or("");
    let codename = release["codename"].as_str().unwrap_or("");
    let key = format!("{}:{}:{}", release_name, release_version, codename);
    let entry = state.strategy_history.entry(key).or_default();
    for action in plan
        .actions
        .iter()
        .filter(|action| scope.is_none_or(|scope| action.instance_id == scope))
    {
        entry.insert(action.instance_id.clone(), action.strategy.clone());
    }
    Ok(())
}

/// 事务档案保存门禁复制的介质与旁挂文件，供灾难恢复（stage38）。
fn persist_operation_input(
    verified: &crate::trustgate::VerifiedMedia,
    db: &StateDb,
    tx_id: &str,
    plan_digest: &str,
    scope: Option<&str>,
) -> Result<()> {
    // A-DEC-01：每次正式操作归档 Contract 原始字节 + archive-manifest；目录介质同样归档。
    let input = db.dir.join("operations").join(tx_id).join("input");
    crate::atomic_fs::create_dir_all_synced(&input)?;
    let raw_contract = std::fs::read(verified.root().join("contract.json"))
        .map_err(|e| xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &e, format!("无法读取已验证介质 Contract 原始字节: {}", e)))?;
    let contract_sha256 = xpkg::sha256_bytes(&raw_contract);
    if contract_sha256 != verified.contract_sha256()? {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "归档 Contract 原始字节摘要与门禁不符".to_string());
    }
    crate::atomic_fs::write_file_synced(&input.join("contract.json"), &raw_contract)?;
    let contract = verified.contract()?;
    // A-DEC-01 / D-UR-03：归档重放所需的元数据原始字节（profile/lock/environments）。
    for (source_name, archive_name) in [
        ("xprofile.json", "xprofile.json"),
        ("xp_lock.json", "xp_lock.json"),
        ("environments.json", "environments.json"),
    ] {
        let source = verified.root().join(source_name);
        if source.is_file() {
            let raw = std::fs::read(&source).map_err(|e| {
                xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &e, format!("无法读取归档材料 {}: {}", source.display(), e))
            })?;
            crate::atomic_fs::write_file_synced(&input.join(archive_name), &raw)?;
        } else if source_name != "environments.json" {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                "安装介质缺少重放材料 {}（A-DEC-01/D-UR-03）",
                source_name
            ));
        }
    }
    // 包内容按摘要进入安装根内容寻址存储，操作档案只引用摘要（不重复复制大包）。
    let store_dir = db.dir.join("package-store");
    crate::atomic_fs::create_dir_all_synced(&store_dir)?;
    let mut package_materials = Vec::new();
    for package in &contract.packages {
        let package_path = verified.package_path(&package.instance_id)?;
        let actual_sha = xpkg::sha256_file(&package_path)?;
        if actual_sha != package.sha256 {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                "归档包摘要与契约不符: {} 期望 {} 实际 {}",
                package.instance_id, package.sha256, actual_sha
            ));
        }
        let target = store_dir.join(format!("{}.zxp", package.sha256));
        if !target.is_file() {
            let temp = store_dir.join(format!(
                ".{}.{}.tmp",
                package.sha256,
                std::process::id()
            ));
            crate::atomic_fs::copy_file_synced(&package_path, &temp)?;
            if xpkg::sha256_file(&temp)? != package.sha256 {
                let _ = std::fs::remove_file(&temp);
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                    "包归档副本摘要校验失败: {}",
                    package.instance_id
                ));
            }
            std::fs::rename(&temp, &target).map_err(|e| {
                xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &e, format!("发布包归档副本失败: {}", e))
            })?;
        } else if xpkg::sha256_file(&target)? != package.sha256 {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                "已存在包归档副本摘要损坏: {}",
                package.instance_id
            ));
        }
        package_materials.push(json!({
            "instance_id": package.instance_id,
            "sha256": package.sha256,
            "path": format!("package-store/{}.zxp", package.sha256),
        }));
    }
    let environments_material = if input.join("environments.json").is_file() {
        json!("input/environments.json")
    } else {
        Value::Null
    };
    let environments_sha256 = if input.join("environments.json").is_file() {
        json!(xpkg::sha256_file(&input.join("environments.json"))?)
    } else {
        Value::Null
    };
    let manifest = json!({
        "spec": xpkg::SPEC_VERSION,
        "type": "archive-manifest",
        "operate_id": tx_id,
        "contract_sha256": contract_sha256,
        "contract_digest": contract.digest,
        "profile_sha256": contract.profile.sha256,
        "lock_sha256": contract.lock.sha256,
        "environments_sha256": environments_sha256,
        "scope": scope,
        "plan_digest": plan_digest,
        "media": {
            "kind": verified.kind().as_str(),
            "sha256": verified.media_sha256(),
        },
        "packages": package_materials,
        "materials": {
            "contract": "input/contract.json",
            "profile": "input/xprofile.json",
            "lock": "input/xp_lock.json",
            "environments": environments_material,
            "plan": "plan.json",
        },
    });
    let op_dir = db.dir.join("operations").join(tx_id);
    crate::action::write_json_atomic(&op_dir.join("archive-manifest.json"), &manifest)?;
    if let Some(source) = verified.source_copy() {
        let target = input.join("source.xpse");
        crate::atomic_fs::copy_file_synced(source, &target)?;
        if let Some(expected) = verified.media_sha256() {
            if xpkg::sha256_file(&target)? != expected {
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "介质审计副本与门禁摘要不符".to_string());
            }
        }
        for (from, name) in [
            (
                verified.input().with_extension("xpse.sha256"),
                "source.xpse.sha256",
            ),
            (
                verified.input().with_extension("xpse.sig"),
                "source.xpse.sig",
            ),
        ] {
            if from.is_file() {
                if name.ends_with(".sig") {
                    crate::action::copy_json_atomic(&from, &input.join(name))?;
                } else {
                    crate::atomic_fs::copy_file_synced(&from, &input.join(name))?;
                }
            }
        }
    }
    Ok(())
}

/// 介质 environments 目录合并后是否改变当前 catalog（D-UR-09 全字段判定）。
fn catalog_would_change(verified: &crate::trustgate::VerifiedMedia, db: &StateDb) -> Result<bool> {
    let media_path = verified.root().join("environments.json");
    if !media_path.is_file() {
        return Ok(false);
    }
    let media: Value = crate::action::read_json(&media_path)?;
    if media["spec"].as_str() != Some("xpn/4") || media["type"] != "environments" {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "介质环境目录 spec/type 不符".to_string());
    }
    let current = crate::index::read_environments_catalog(&db.dir)?;
    let mut merged = current.clone();
    for (key, definition) in media["environments"].as_object().into_iter().flatten() {
        merged.insert(key.clone(), definition.clone());
    }
    Ok(merged != current)
}

/// 合并介质环境目录到本机目录；事务快照会记录修改前后的 catalog。
fn merge_environment_catalog(
    verified: &crate::trustgate::VerifiedMedia,
    db: &StateDb,
) -> Result<()> {
    let media_path = verified.root().join("environments.json");
    if !media_path.is_file() {
        return Ok(());
    }
    let media: Value = crate::action::read_json(&media_path)?;
    if media["spec"].as_str() != Some("xpn/4") || media["type"] != "environments" {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "介质环境目录 spec/type 不符".to_string());
    }
    let mut catalog = crate::index::read_environments_catalog(&db.dir)?;
    for (key, definition) in media["environments"].as_object().into_iter().flatten() {
        catalog.insert(key.clone(), definition.clone());
    }
    crate::atomic_fs::create_dir_all_synced(&db.dir)?;
    let value = json!({
        "spec": "xpn/4",
        "type": "environments",
        "environments": catalog,
    });
    crate::persistence::save_environments_catalog(db, &value)
}

/// 安装成功指针：state.validate_storage 用它检测安装根迁移与指针/操作不一致。
fn install_success_pointer(
    db: &StateDb,
    operation_id: &str,
    parent_operate_id: Option<&str>,
) -> Result<Value> {
    let operation_path = db
        .dir
        .join("operations")
        .join(operation_id)
        .join("operation.json");
    let mut operation = crate::action::read_json(&operation_path)?;
    if let Some(parent) = parent_operate_id {
        operation["parent_operate_id"] = json!(parent);
        crate::action::write_json_atomic(&operation_path, &operation)?;
    }
    let output = json!({
        "installed": db.dir.join("installed.json"),
        "sha256": xpkg::sha256_file(&db.dir.join("installed.json"))?,
    });
    Ok(json!({
        "operate_id": operation_id,
        "parent_operate_id": parent_operate_id,
        "status": "succeeded",
        "operation": operation_path,
        "record": {
            "spec": "xpn/4",
            "type": "install-operation",
            "operate_id": operation_id,
            "status": "succeeded",
            "stage": "finished",
            "input": {
                "kind": operation["kind"],
                "source": operation["source"],
                "command": operation["command"],
            },
            "output": output,
            "error": Value::Null,
        },
        "output": output,
    }))
}

/// install 成功提交后持久化 hook 脚本；remove 依赖这些脚本执行 pre/post_remove。
fn persist_hooks(
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
    db: &StateDb,
    guard: &PathGuard,
) -> Result<()> {
    for action in &plan.actions {
        if action.action == "skip" || action.strategy == "deb" {
            continue;
        }
        let hooks: Vec<&crate::deployment_plan::PlanHook> = plan
            .hooks
            .iter()
            .filter(|hook| hook.instance_id == action.instance_id)
            .collect();
        let prefix = Path::new(&action.physical_prefix);
        let dir = db.hook_dir(prefix, &action.instance_id)?;
        let dir = guard.check_directory(dir.to_string_lossy().as_ref())?;
        if dir.exists() {
            crate::atomic_fs::remove_dir_all_synced(&dir)?;
        }
        if hooks.is_empty() {
            continue;
        }
        crate::atomic_fs::create_dir_all_synced(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
        crate::atomic_fs::fsync_dir(&dir)?;
        let package_path = verified.package_path(&action.instance_id)?;
        for hook in hooks {
            let Some(phase) = hook_phase(&hook.trigger) else {
                continue;
            };
            let data = read_member(package_path, &hook.member)?;
            let target = dir.join(phase);
            crate::atomic_fs::write_file_synced(&target, &data)?;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
            crate::atomic_fs::fsync_file(&target)?;
        }
    }
    Ok(())
}

fn hook_phase(trigger: &str) -> Option<&'static str> {
    match trigger {
        "pre_stage" => Some("pre_install"),
        "post_commit" => Some("post_install"),
        "pre_remove" => Some("pre_remove"),
        "post_remove" => Some("post_remove"),
        _ => None,
    }
}

struct PendingFile {
    staging: PathBuf,
    physical: PathBuf,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    replace_existing: bool,
    expected_identity: Option<crate::atomic_fs::FileIdentity>,
    keep_candidate: Option<PathBuf>,
    keep_source: Option<PathBuf>,
}

fn path_is_managed(index: &Value, physical: &str) -> bool {
    crate::ownership::entry(index, physical)
        .and_then(|entry| entry.get("owners"))
        .and_then(Value::as_array)
        .is_some_and(|owners| !owners.is_empty())
}

/// 负责人 2026-12-21 边界决策：边界以 XPN 为主，首次 install 遇到既有
/// 外部/未记账普通文件或目录时直接覆盖并接管，不备份、不负责恢复原有文件，
/// 仅输出 warning 日志。
fn warn_unmanaged_overwrite(kind: &str, physical: &str) {
    crate::warn!(
        "覆盖既有外部/未记账{} {}（XPN 接管，不备份/不恢复原有文件）",
        kind,
        physical
    );
}

/// 写入前用当前观测对象核对计划前置条件（消除“检查后、观察前”的外部创建窗口）。
fn check_entry_precondition(
    precondition: Option<&deployment_plan::PreconditionPath>,
    existing: Option<&std::fs::Metadata>,
    physical: &Path,
    physical_text: &str,
) -> Result<()> {
    let Some(precondition) = precondition else {
        return Ok(());
    };
    let mismatch = |actual: &str| {
        crate::xpkg::err_categorized_fail_closed("E_APPLY_FAILED", "apply", format!(
            "precondition 不满足: {} 期望 {}:{} 实际 {}",
            physical_text, precondition.kind, precondition.expected, actual
        ))
    };
    match precondition.kind.as_str() {
        "absent" => {
            if existing.is_some() {
                return mismatch("存在（预检后被外部创建或仍在）");
            }
        }
        "link" => {
            let Some(meta) = existing else {
                return mismatch("absent");
            };
            if !meta.file_type().is_symlink() {
                return mismatch("非链接");
            }
            let target = std::fs::read_link(physical)
                .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?
                .to_string_lossy()
                .to_string();
            if target != precondition.expected {
                return mismatch(&format!("link:{}", target));
            }
        }
        "dir" => {
            let Some(meta) = existing else {
                return mismatch("absent");
            };
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return mismatch("非目录");
            }
        }
        "file" => {
            let Some(meta) = existing else {
                return mismatch("absent");
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                return mismatch("非普通文件");
            }
            let digest = xpkg::sha256_file(physical)?;
            if digest != precondition.expected {
                return mismatch(&format!("sha256:{}", digest));
            }
        }
        _ => return mismatch("unsupported"),
    }
    Ok(())
}

/// IOD-006-R7：覆盖旧符号链接前，旧链接必须是根内相对链接（不得绝对/越界）。
fn ensure_existing_link_safe(guard: &PathGuard, physical: &Path) -> Result<()> {
    let target = std::fs::read_link(physical)
        .map_err(|error| xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &error, format!("无法读取旧链接 {}: {}", physical.display(), error)))?;
    if target.is_absolute() {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
            "拒绝覆盖指向绝对路径的旧符号链接（逃逸风险）: {} -> {}",
            physical.display(),
            target.display()
        ));
    }
    let resolved = physical
        .parent()
        .unwrap_or_else(|| Path::new("/"))
        .join(&target);
    let normalized = crate::pathguard::normalize_absolute(&resolved)?;
    guard.check_target(&normalized.to_string_lossy())?;
    Ok(())
}

/// 受管目录→文件/链接仅允许空且当前由 XPN 管理、非共享的目录（IOD-006-R7；
/// 未记账既有目录按负责人 2026-12-21 边界决策直接覆盖，不进入本检查）。
fn require_empty_xpn_dir(
    _db: &StateDb,
    index: &serde_json::Value,
    physical: &str,
) -> Result<()> {
    let entry = crate::ownership::entry(index, physical).ok_or_else(|| {
        xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!(
            "目录冲突: {} 已存在且未由 XPN 记账，拒绝替换其类型",
            physical
        ))
    })?;
    if entry["kind"].as_str() != Some("dir") {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
            "路径冲突: {} 已存在非目录对象，拒绝替换为目录",
            physical
        ));
    }
    let owners = entry["owners"].as_array().map(Vec::len).unwrap_or(0);
    if owners > 1 {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
            "目录冲突: {} 由多个软件包共享，拒绝替换其类型",
            physical
        ));
    }
    let path = Path::new(physical);
    let mut entries = std::fs::read_dir(path).map_err(|error| {
        xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &error, format!("无法读取目录 {}: {}", physical, error))
    })?;
    if entries.next().is_some() {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
            "目录冲突: {} 非空，拒绝替换其类型",
            physical
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_actions(
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
    root: &Path,
    staging_root: &Path,
    db: &StateDb,
    tx: &mut crate::transaction::Transaction,
    state: &mut crate::state::State,
    applied: &mut Vec<Value>,
    guard: &PathGuard,
    hook_log: &mut Vec<Value>,
    dependencies: &BTreeMap<String, BTreeMap<String, String>>,
    ranges: &BTreeMap<String, BTreeMap<String, String>>,
    build_configs: &BTreeMap<String, Value>,
    probe_names: &BTreeSet<String>,
    scope: Option<&str>,
) -> Result<()> {
    let contract = verified.require_contract()?;
    for action in &plan.actions {
        if scope.is_some_and(|scope| action.instance_id != scope) {
            continue;
        }
        if action.action == "skip" {
            applied.push(json!({"instance_id": action.instance_id, "action": "skip"}));
            continue;
        }
        let package = contract
            .packages
            .iter()
            .find(|package| package.instance_id == action.instance_id)
            .ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!("契约缺少实例 {}", action.instance_id)))?;
        let instance_hooks: Vec<&crate::deployment_plan::PlanHook> = plan
            .hooks
            .iter()
            .filter(|hook| hook.instance_id == action.instance_id)
            .collect();
        let ledger = execute_action(
            ActionExecutionContext {
                action,
                package,
                contract,
                verified,
                install_root: root,
                staging_root,
                db,
                hooks: &instance_hooks,
                guard,
                probe_names,
            },
            tx,
            hook_log,
            state,
        )?;
        let instance = crate::identity::InstanceId::parse(&action.instance_id)?;
        let scope = match instance {
            crate::identity::InstanceId::Package { scope, .. } => scope,
            _ => None,
        };
        let targets = dependencies
            .get(&action.instance_id)
            .cloned()
            .unwrap_or_default();
        let dependency_ranges = ranges.get(&action.instance_id).cloned().unwrap_or_default();
        let resolved_dependencies = targets
            .iter()
            .map(|(logical, target)| {
                (
                    target.clone(),
                    crate::state::ResolvedDependency {
                        name: logical.clone(),
                        range: dependency_ranges.get(logical).cloned().unwrap_or_default(),
                    },
                )
            })
            .collect();
        state.packages.insert(
            action.instance_id.clone(),
            PkgInfo {
                name: action.name.clone(),
                provider: "package".to_string(),
                scope,
                source_id: Some(package.source_id.clone()),
                version: action.version.clone(),
                build_id: action.build_id.clone(),
                build_config_hash: Some(package.build_config_hash.clone()),
                build_config: build_configs.get(&action.instance_id).cloned(),
                strategy: action.strategy.clone(),
                sha256: Some(package.sha256.clone()),
                dependencies: resolved_dependencies,
                prerequisites: package.prerequisites.clone(),
                package_file: Some(package.file.clone()),
                installed_at: Some(crate::state::now_iso()?),
                status: Some(crate::state::PackageStatus::Installed),
                install_fingerprint: action.install_fingerprint.clone(),
                operation_id: Some(tx.id().to_string()),
                ledger_sha256: ledger["ledger_sha256"].as_str().map(str::to_string),
            },
        );
        applied.push(json!({
            "instance_id": action.instance_id,
            "action": action.action,
            "files": ledger["files"].as_object().map(|map| map.len()).unwrap_or(0),
        }));
    }
    // 环境绑定属于部署结果的一部分：写入 state 供 list/show/graph 使用。
    // 单实例 install 仅写入目标 action 闭包所需的绑定（O0-02）。
    let scoped_bindings = crate::deployment_plan::scoped_environment_bindings(plan, scope);
    for binding in scoped_bindings
        .as_object()
        .into_iter()
        .flatten()
        .map(|(_, value)| value)
    {
        if let Some(id) = binding["instance_id"].as_str() {
            state
                .environment_bindings
                .insert(id.to_string(), binding.clone());
        }
    }
    Ok(())
}

fn deb_conffile_entry<'a>(
    action: &'a Action,
    raw: &str,
) -> Result<(&'a crate::deployment_plan::PlanEntry, String)> {
    let relocated = crate::xpkg::instance_payload_path(&action.instance_id, raw).map_err(|error| {
        xpkg::XpkgError::new_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!("deb conffile 路径重定位失败 {}: {}", raw, error.message),
        )
    })?;
    let entry = action
        .entries
        .iter()
        .find(|entry| entry.path == relocated && entry.kind == "file")
        .ok_or_else(|| {
            xpkg::XpkgError::new_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!("deb conffile 缺少契约文件条目: {} -> {}", raw, relocated),
            )
        })?;
    Ok((entry, relocated))
}

fn observe_deb_conffile(physical: &Path) -> Result<(String, u32, u32, u32)> {
    let metadata = std::fs::symlink_metadata(physical).map_err(|error| {
        xpkg::XpkgError::new_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!("无法观测 deb conffile {}: {}", physical.display(), error),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(xpkg::XpkgError::new_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!("deb conffile 不是普通文件: {}", physical.display()),
        ));
    }
    let digest = xpkg::sha256_file(physical).map_err(|error| {
        xpkg::XpkgError::new_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!("无法读取 deb conffile {}: {}", physical.display(), error),
        )
    })?;
    Ok((
        digest,
        (metadata.permissions().mode() & 0o7777) as u32,
        metadata.uid(),
        metadata.gid(),
    ))
}

fn observe_hook_path(path: &str) -> Result<String> {
    deployment_plan::observe(path).map_err(|error| {
        xpkg::XpkgError::new_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!("hook 观测失败 {}: {}", path, error.message),
        )
    })
}

#[allow(clippy::too_many_arguments)]
fn execute_deb_action(
    context: ActionExecutionContext,
    tx: &mut crate::transaction::Transaction,
    hook_log: &mut Vec<Value>,
    state: &mut crate::state::State,
) -> Result<Value> {
    let ActionExecutionContext {
        action,
        package,
        contract,
        verified,
        install_root,
        staging_root,
        db,
        hooks,
        guard,
        probe_names,
    } = context;
    let package_path = resolve_package(verified, package)?;
    let old_ledger = db.files_db(&action.instance_id)?;
    let new_paths: BTreeSet<String> = action
        .entries
        .iter()
        .map(|entry| entry.physical.clone())
        .collect();
    let shared_backups = crate::install::backup_shared_owned_paths(
        db,
        state,
        &action.instance_id,
        &old_ledger,
        &new_paths,
    )?;
    let mut xpkg = crate::index::read_zxp_xpkg(&package_path)?;
    if xpkg.instance_id.is_none() {
        xpkg.instance_id = Some(action.instance_id.clone());
    }
    let dest = guard.check_directory(&action.physical_prefix)?;
    // OPT-S-004：dpkg 写入前同时 guard 新包写入面与旧包独有/删除面（旧 ledger、
    // dpkg 记录与归档旧 deb），避免 dpkg 先删除根外/链接路径再事后发现。
    for entry in &action.entries {
        if entry.kind == "dir" {
            guard.check_directory(&entry.physical)?;
        } else {
            guard.check_target(&entry.physical)?;
        }
    }
    for directory in &action.directories {
        guard.check_directory(&directory.physical)?;
    }
    crate::install::guard_old_deb_write_paths(db, &old_ledger, &action.instance_id, install_root, guard)?;
    crate::atomic_fs::create_dir_all_synced_in(install_root, &dest)?;
    let hook_dir = db.deb_hook_dir_for_version(&dest, &action.instance_id, &action.version)?;
    if !xpkg.hooks.is_empty() {
        crate::install::persist_install_hooks(&package_path, &xpkg, &hook_dir)?;
    }
    let in_copy = install_root != Path::new("/");
    if in_copy {
        run_trigger(
            hooks,
            "pre_stage",
            &HookRunContext {
                package: &package_path,
                staging_root,
                install_root,
                scan_paths: &[],
                guard,
            },
            hook_log,
        )?;
    }
    let deb_file = crate::deb::materialize_deb(
        &package_path,
        &xpkg,
        contract,
        &action.instance_id,
        probe_names,
    )?;
    let mut conffiles = serde_json::Map::new();
    for relative in &xpkg.conffiles {
        let (entry, relocated) = deb_conffile_entry(action, relative)?;
        let digest = entry.sha256_final.clone().ok_or_else(|| {
            xpkg::XpkgError::new_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!("deb conffile 缺少契约摘要: {}", relocated),
            )
        })?;
        conffiles.insert(
            relocated,
            json!({
                "sha256_initial": digest,
                "sha256_current": digest,
                "mode": entry.mode,
                "uid": entry.uid,
                "gid": entry.gid,
                "state": "pristine",
                "action_on_remove": "keep",
            }),
        );
    }
    let mut ledger = json!({
        "spec": xpkg::SPEC_VERSION,
        "type": "file-ledger",
        "instance_id": action.instance_id,
        "root": install_root.to_string_lossy(),
        "logical_prefix": action.logical_prefix,
        "physical_prefix": action.physical_prefix,
        "manager": "deb",
        "deb_name": crate::deb::deb_package_name(&xpkg),
        "files": {},
        "links": {},
        "conffiles": conffiles,
        "directories": [],
        "operation_id": tx.id(),
    });
    crate::persistence::finalize_ledger_digest(&mut ledger);
    tx.prepare(
        db,
        &action.instance_id,
        &action.action,
        &action.strategy,
        install_root,
        &action.logical_prefix,
        ledger.clone(),
    )?;
    if state
        .packages
        .get(&action.instance_id)
        .is_some_and(|info| info.strategy != action.strategy)
    {
        crate::install::strategy_switch(db, state, &action.instance_id, &action.strategy)?;
    }
    if in_copy {
        run_trigger(
            hooks,
            "pre_commit",
            &HookRunContext {
                package: &package_path,
                staging_root,
                install_root,
                scan_paths: &[],
                guard,
            },
            hook_log,
        )?;
    }
    // OPT-S-004：dpkg 写入前先对完整归档目标路径做 lexical + 父目录 nofollow
    // 检查，避免 dpkg 先写根外/链接路径再由事后回滚发现问题。
    for entry in &action.entries {
        if entry.kind == "dir" {
            guard.check_directory(&entry.physical)?;
        } else {
            guard.check_target(&entry.physical)?;
        }
    }
    for directory in &action.directories {
        guard.check_directory(&directory.physical)?;
    }
    crate::deb::install_deb_file(&deb_file, install_root)?;
    crate::atomic_fs::sync_filesystem(install_root)?;
    crate::install::restore_shared_owned_paths(install_root, &shared_backups)?;
    crate::install::restore_strategy_conffiles(db, &action.instance_id, &dest)?;
    // 统一 DEB 载荷使用逻辑前缀；dpkg 安装后将占位符替换文件重定位为物理前缀内容。
    crate::deb::relocate_installed_substitutions(
        &package_path,
        contract,
        &action.instance_id,
        &action.physical_prefix,
        install_root,
    )?;
    crate::atomic_fs::sync_filesystem(install_root)?;
    // 安装后回填 conffile 的契约期望摘要与实际摘要；观测错误严格传播。
    let mut conffiles_after = serde_json::Map::new();
    for relative in &xpkg.conffiles {
        let (entry, relocated) = deb_conffile_entry(action, relative)?;
        let initial = entry.sha256_final.clone().ok_or_else(|| {
            xpkg::XpkgError::new_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!("deb conffile 缺少契约摘要: {}", relocated),
            )
        })?;
        let physical = PathBuf::from(&entry.physical);
        let (current, mode, uid, gid) = observe_deb_conffile(&physical)?;
        let state = if initial == current {
            "pristine"
        } else {
            "modified"
        };
        conffiles_after.insert(
            relocated,
            json!({
                "sha256_initial": initial,
                "sha256_current": current,
                "mode": mode,
                "uid": uid,
                "gid": gid,
                "state": state,
                "action_on_remove": "keep",
            }),
        );
    }
    ledger["conffiles"] = Value::Object(conffiles_after);

    let mut files_ledger = serde_json::Map::new();
    let mut links_ledger = serde_json::Map::new();
    let mut directories_ledger = serde_json::Map::new();
    let mut index = crate::ownership::load_or_rebuild(db, state)?;
    for entry in &action.entries {
        let physical = guard.check_target(&entry.physical)?;
        let physical_text = physical.to_string_lossy().to_string();
        if entry.kind == "link" {
            let target = entry
                .target
                .as_deref()
                .ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!("链接缺少 target: {}", entry.path)))?;
            links_ledger.insert(entry.path.clone(), json!(target));
            let metadata = std::fs::symlink_metadata(&physical)
                .map_err(|error| xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &error, format!("无法读取链接 {}: {}", physical_text, error)))?;
            crate::ownership::upsert_owned(
                &mut index,
                &physical_text,
                "link",
                &xpkg::sha256_bytes(target.as_bytes()),
                (metadata.permissions().mode() & 0o7777) as u64,
                metadata.uid() as u64,
                metadata.gid() as u64,
                &action.instance_id,
            );
            continue;
        }
        if entry.kind != "file" {
            continue;
        }
        let metadata = std::fs::symlink_metadata(&physical)
            .map_err(|error| xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &error, format!("无法读取文件 {}: {}", physical_text, error)))?;
        let digest = xpkg::sha256_file(&physical)?;
        files_ledger.insert(
            entry.path.clone(),
            json!({
                "sha256": digest,
                "size": metadata.len(),
                "mode": metadata.permissions().mode() & 0o7777,
                "uid": metadata.uid(),
                "gid": metadata.gid(),
                "mtime": metadata.mtime(),
                "kind": "file",
            }),
        );
        crate::ownership::upsert_owned(
            &mut index,
            &physical_text,
            "file",
            &digest,
            (metadata.permissions().mode() & 0o7777) as u64,
            metadata.uid() as u64,
            metadata.gid() as u64,
            &action.instance_id,
        );
    }
    for directory in &action.directories {
        let relative = if directory.physical == action.physical_prefix {
            "/".to_string()
        } else {
            directory
                .physical
                .strip_prefix(&format!("{}/", action.physical_prefix))
                .map(str::to_string)
                .ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!("目录不在实例前缀内: {}", directory.physical)))?
        };
        let physical = guard.check_directory(&directory.physical)?;
        let metadata = std::fs::symlink_metadata(&physical).map_err(|error| {
            xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &error, format!("无法读取目录 {}: {}", physical.display(), error))
        })?;
        let mode = metadata.permissions().mode() & 0o7777;
        directories_ledger.insert(
            relative.clone(),
            json!({"path": relative.clone(), "mode": mode, "uid": metadata.uid(), "gid": metadata.gid()}),
        );
        crate::ownership::upsert_directory(
            &mut index,
            &physical.to_string_lossy(),
            mode as u64,
            metadata.uid() as u64,
            metadata.gid() as u64,
            &action.instance_id,
        );
    }
    let new_dirs: BTreeSet<String> = directories_ledger.keys().cloned().collect();
    for relative in old_ledger["files"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, _)| key)
        .chain(old_ledger["links"].as_object().into_iter().flatten().map(|(key, _)| key))
    {
        let Ok(old_physical) = crate::profile::physical_path(
            &PathBuf::from(old_ledger["root"].as_str().unwrap_or("/")),
            old_ledger["logical_prefix"].as_str().unwrap_or("/"),
            relative,
        ) else {
            continue;
        };
        let retained = (files_ledger.contains_key(relative)
            || links_ledger.contains_key(relative)
            || new_dirs.contains(relative))
            && crate::profile::physical_path(install_root, &action.logical_prefix, relative)
                .is_ok_and(|new_physical| new_physical == old_physical);
        if !retained {
            crate::ownership::remove_owner(&mut index, &old_physical.to_string_lossy(), &action.instance_id);
        }
    }
    for directory in old_ledger["directories"].as_array().into_iter().flatten() {
        let relative = directory["path"].as_str().unwrap_or("/");
        let root = PathBuf::from(old_ledger["root"].as_str().unwrap_or("/"));
        let prefix = old_ledger["logical_prefix"].as_str().unwrap_or("/");
        let old_physical = if relative == "/" {
            crate::profile::physical_prefix(&root, prefix)
        } else {
            crate::profile::physical_path(&root, prefix, relative)
        };
        let Ok(old_physical) = old_physical else {
            continue;
        };
        let new_physical = if relative == "/" {
            crate::profile::physical_prefix(install_root, &action.logical_prefix)
        } else {
            crate::profile::physical_path(install_root, &action.logical_prefix, relative)
        };
        let retained = (new_dirs.contains(relative)
            || files_ledger.contains_key(relative)
            || links_ledger.contains_key(relative))
            && new_physical.is_ok_and(|new_physical| new_physical == old_physical);
        if !retained {
            crate::ownership::remove_owner(&mut index, &old_physical.to_string_lossy(), &action.instance_id);
        }
    }
    crate::log::trace(&format!("实例目录集合: {:?}; 所有权索引: {}", new_dirs, index));
    crate::persistence::save_ownership_index(db, &index)?;
    ledger["files"] = Value::Object(files_ledger);
    ledger["links"] = Value::Object(links_ledger);
    ledger["directories"] = json!(directories_ledger.into_values().collect::<Vec<_>>());
    crate::persistence::finalize_ledger_digest(&mut ledger);
    let cached = db.deb_path(&action.instance_id)?;
    if let Some(parent) = cached.parent() {
        crate::atomic_fs::create_dir_all_synced(parent)?;
    }
    crate::atomic_fs::copy_file_synced(&deb_file, &cached)?;
    crate::persistence::save_ledger_ref(db, &action.instance_id, &ledger)?;
    tx.finish_package(db, &action.instance_id, ledger.clone())?;
    Ok(ledger)
}

struct HookRunContext<'a> {
    package: &'a Path,
    staging_root: &'a Path,
    install_root: &'a Path,
    scan_paths: &'a [String],
    guard: &'a PathGuard,
}

fn run_trigger(
    hooks: &[&crate::deployment_plan::PlanHook],
    trigger: &str,
    context: &HookRunContext,
    log: &mut Vec<Value>,
) -> Result<()> {
    let HookRunContext {
        package,
        staging_root,
        install_root,
        scan_paths,
        guard,
    } = context;
    const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    for (sequence, hook) in hooks
        .iter()
        .filter(|hook| hook.trigger == trigger)
        .enumerate()
    {
        let data = read_member(package, &hook.member)?;
        // Hook 只能执行来自可信介质、且与契约声明摘要一致的成员。
        let actual = xpkg::sha256_bytes(&data);
        if actual != hook.sha256 {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                "hook 成员摘要与计划不符: {} 期望 {} 实际 {}",
                hook.member, hook.sha256, actual
            ));
        }
        let directory = staging_root
            .join("hooks")
            .join(crate::identity::safe_name(&hook.instance_id));
        crate::atomic_fs::create_dir_all_synced(&directory)?;
        let path = directory.join(trigger);
        crate::atomic_fs::write_file_synced(&path, &data)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
        crate::atomic_fs::fsync_file(&path)?;
        let before = if hook.purity == "impure" {
            None
        } else {
            let mut observed = Vec::new();
            for path in scan_paths.iter() {
                observed.push((path.clone(), observe_hook_path(path)?));
            }
            Some(observed)
        };
        let cwd = if Path::new(&hook.cwd).is_dir() {
            guard.check_directory(&hook.cwd)?
        } else {
            guard.check_directory(&install_root.to_string_lossy())?
        };
        let mut command = std::process::Command::new("timeout");
        command
            .arg("-k")
            .arg("5")
            .arg(hook.timeout.to_string())
            .arg(&path)
            .current_dir(&cwd);
        if !hook.env.inherit {
            command.env_clear();
            command.env("PATH", DEFAULT_PATH);
        }
        for (key, value) in &hook.env.set {
            command.env(key, value);
        }
        let output = command
            .output()
            .map_err(|e| xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &e, format!("hook 执行失败: {}", e)))?;
        let success = output.status.success();
        let mut violations = Vec::new();
        if let Some(before) = before {
            for (target, expected) in before {
                let actual = observe_hook_path(&target)?;
                if actual == expected {
                    continue;
                }
                let allowed = hook.purity == "bounded"
                    && hook.outputs.iter().any(|output| {
                        let absolute = install_root
                            .join(output.trim_start_matches('/'))
                            .to_string_lossy()
                            .to_string();
                        target == absolute || target.starts_with(&format!("{}/", absolute))
                    });
                if !allowed {
                    violations.push(json!({
                        "path": target,
                        "expected": expected,
                        "actual": actual,
                    }));
                }
            }
        }
        log.push(json!({
            "sequence": sequence + 1,
            "trigger": trigger,
            "instance_id": hook.instance_id,
            "member": hook.member,
            "sha256": hook.sha256,
            "exit_code": output.status.code(),
            "success": success,
            "stdout": String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(64 * 1024)]),
            "stderr": String::from_utf8_lossy(&output.stderr[..output.stderr.len().min(64 * 1024)]),
            "purity": hook.purity,
            "violations": violations,
        }));
        if !success {
            let stderr = String::from_utf8_lossy(&output.stderr);
            let message = format!("钩子失败: {} {}: {}", trigger, hook.member, stderr.trim());
            if hook.failure == "warn" {
                crate::info!("  警告: {}", message);
            } else {
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", message);
            }
        }
        if !violations.is_empty() {
            let message = format!(
                "hook {} {} 违反纯度 {}: {} 处越界写入",
                trigger,
                hook.member,
                hook.purity,
                violations.len()
            );
            if hook.failure == "warn" {
                crate::info!("  警告: {}", message);
            } else {
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", message);
            }
        }
    }
    Ok(())
}

fn run_post_commit_hooks(
    actions: &[&Action],
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
    install_root: &Path,
    staging_root: &Path,
    hook_log: &mut Vec<Value>,
    guard: &PathGuard,
) {
    for action in actions {
        if action.action == "skip" || (action.strategy == "deb" && install_root == Path::new("/")) {
            continue;
        }
        let package_path = match verified.package_path(&action.instance_id) {
            Ok(path) => path.to_path_buf(),
            Err(_) => {
                hook_log.push(json!({
                    "trigger": "post_commit", "instance_id": action.instance_id,
                    "member": "", "success": false, "violations": [],
                    "error": "契约缺少 post-commit hook 的包路径",
                }));
                continue;
            }
        };
        let hooks: Vec<&crate::deployment_plan::PlanHook> = plan
            .hooks
            .iter()
            .filter(|hook| hook.instance_id == action.instance_id)
            .collect();
        let scan_paths: Vec<String> = action
            .entries
            .iter()
            .map(|entry| entry.physical.clone())
            .chain(
                action
                    .directories
                    .iter()
                    .map(|directory| directory.physical.clone()),
            )
            .collect();
        for trigger in ["post_commit", "post_install"] {
            if let Err(error) = run_trigger(
                &hooks,
                trigger,
                &HookRunContext {
                    package: &package_path,
                    staging_root,
                    install_root,
                    scan_paths: &scan_paths,
                    guard,
                },
                hook_log,
            ) {
                hook_log.push(json!({
                    "trigger": trigger, "instance_id": action.instance_id,
                    "member": "", "success": false, "violations": [],
                    "error": error.to_string(),
                }));
            }
        }
    }
}

struct ActionExecutionContext<'a> {
    action: &'a Action,
    package: &'a PackageSpec,
    contract: &'a Contract,
    verified: &'a crate::trustgate::VerifiedMedia,
    install_root: &'a Path,
    staging_root: &'a Path,
    db: &'a StateDb,
    hooks: &'a [&'a crate::deployment_plan::PlanHook],
    guard: &'a PathGuard,
    probe_names: &'a BTreeSet<String>,
}

/// O2-03：每个 action 复用一次 ZXP 读取器，避免逐 entry 重开归档。
struct ActionZipReader {
    package: PathBuf,
    archive: Option<zip::ZipArchive<std::fs::File>>,
    opens: usize,
}

impl ActionZipReader {
    fn new(package: &Path) -> Self {
        Self {
            package: package.to_path_buf(),
            archive: None,
            opens: 0,
        }
    }

    fn archive(&mut self) -> Result<&mut zip::ZipArchive<std::fs::File>> {
        if self.archive.is_none() {
            let archive_file = std::fs::File::open(&self.package).map_err(|e| {
                xpkg::XpkgError::io_categorized(
                    "E_APPLY_FAILED",
                    "apply",
                    &e,
                    format!("无法读取 {}: {}", self.package.display(), e),
                )
            })?;
            let archive = zip::ZipArchive::new(archive_file).map_err(|e| {
                xpkg::XpkgError::io_categorized(
                    "E_APPLY_FAILED",
                    "apply",
                    &e,
                    format!("不是合法归档 {}: {}", self.package.display(), e),
                )
            })?;
            xpkg::check_container_comment(
                archive.comment(),
                xpkg::Container::Zxp,
                &self.package,
            )?;
            self.archive = Some(archive);
            self.opens += 1;
        }
        Ok(self.archive.as_mut().unwrap())
    }
}

fn stage_file_member(
    action: &Action,
    entry: &deployment_plan::PlanEntry,
    contract_entry: Option<&crate::contract::Entry>,
    package_path: &Path,
    reader: &mut ActionZipReader,
    staging_dir: &Path,
) -> Result<(String, u64)> {
    let staged = staging_dir.join(&entry.path);
    if let Some(parent) = staged.parent() {
        crate::atomic_fs::create_dir_all_synced(parent)?;
    }
    let source = contract_entry
        .and_then(|item| item.source.as_ref())
        .ok_or_else(|| {
            xpkg::XpkgError::new_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!("契约缺少条目来源: {}", entry.path),
            )
        })?;
    let staged_expected = contract_entry.and_then(|item| item.sha256_staged.as_deref());
    let final_expected = entry.sha256_final.as_deref().ok_or_else(|| {
        xpkg::XpkgError::new_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!("条目缺少摘要: {}", entry.path),
        )
    })?;
    let archive = reader.archive()?;
    if entry.substitute {
        let mut member = archive.by_name(&source.member).map_err(|_| {
            xpkg::XpkgError::new_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!("包内缺少 {}: {}", source.member, package_path.display()),
            )
        })?;
        let mut raw = tempfile::NamedTempFile::new_in(staged.parent().unwrap())
            .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
        let (_raw_size, staged_actual) =
            xpkg::copy_stream_limited(&mut member, raw.as_file_mut(), xpkg::MAX_ARCHIVE_MEMBER_SIZE)?;
        drop(member);
        if let Some(expected) = staged_expected {
            if staged_actual != expected {
                return crate::xpkg::err_categorized(
                    "E_APPLY_FAILED",
                    "apply",
                    format!(
                        "staged 摘要不符: {} 期望 {} 实际 {}",
                        entry.path, expected, staged_actual
                    ),
                );
            }
        }
        let logical_pairs =
            contract::substitution_pairs(&action.instance_id, &action.logical_prefix)?;
        let logical_refs: Vec<(&[u8], &[u8])> = logical_pairs
            .iter()
            .map(|(pattern, replacement)| (*pattern, replacement.as_slice()))
            .collect();
        let mut logical_input = std::fs::File::open(raw.path())
            .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
        let logical =
            xpkg::replace_stream(&mut logical_input, &mut std::io::sink(), &logical_refs)?;
        if logical.sha256 != final_expected {
            return crate::xpkg::err_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!(
                    "最终摘要不符: {} 期望 {} 实际 {}",
                    entry.path, final_expected, logical.sha256
                ),
            );
        }
        let physical_pairs =
            contract::substitution_pairs(&action.instance_id, &action.physical_prefix)?;
        let physical_refs: Vec<(&[u8], &[u8])> = physical_pairs
            .iter()
            .map(|(pattern, replacement)| (*pattern, replacement.as_slice()))
            .collect();
        let mut physical_input = std::fs::File::open(raw.path())
            .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
        let outcome =
            xpkg::replace_stream_to_path(&mut physical_input, &staged, &physical_refs)?;
        Ok((outcome.sha256, outcome.written))
    } else {
        let mut member = archive.by_name(&source.member).map_err(|_| {
            xpkg::XpkgError::new_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!("包内缺少 {}: {}", source.member, package_path.display()),
            )
        })?;
        let mut output = std::fs::File::create(&staged)
            .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
        let (size, raw_actual) =
            xpkg::copy_stream_limited(&mut member, &mut output, xpkg::MAX_ARCHIVE_MEMBER_SIZE)?;
        output
            .sync_all()
            .map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
        drop(output);
        if let Some(expected) = staged_expected {
            if raw_actual != expected {
                return crate::xpkg::err_categorized(
                    "E_APPLY_FAILED",
                    "apply",
                    format!(
                        "staged 摘要不符: {} 期望 {} 实际 {}",
                        entry.path, expected, raw_actual
                    ),
                );
            }
        }
        if raw_actual != final_expected {
            return crate::xpkg::err_categorized(
                "E_APPLY_FAILED",
                "apply",
                format!(
                    "最终摘要不符: {} 期望 {} 实际 {}",
                    entry.path, final_expected, raw_actual
                ),
            );
        }
        Ok((raw_actual, size))
    }
}

fn execute_action(
    context: ActionExecutionContext,
    tx: &mut crate::transaction::Transaction,
    hook_log: &mut Vec<Value>,
    state: &mut crate::state::State,
) -> Result<Value> {
    if context.action.strategy == "deb" {
        return execute_deb_action(context, tx, hook_log, state);
    }
    let ActionExecutionContext {
        action,
        package,
        contract,
        verified,
        install_root,
        staging_root,
        db,
        hooks,
        guard,
        probe_names: _,
    } = context;
    let package_path = resolve_package(verified, package)?;
    let scan_paths: Vec<String> = action
        .entries
        .iter()
        .map(|entry| entry.physical.clone())
        .chain(
            action
                .directories
                .iter()
                .map(|directory| directory.physical.clone()),
        )
        .collect();
    run_trigger(
        hooks,
        "pre_stage",
        &HookRunContext {
            package: &package_path,
            staging_root,
            install_root,
            scan_paths: &scan_paths,
            guard,
        },
        hook_log,
    )?;
    let keep: BTreeMap<&str, &str> = action
        .conffiles
        .iter()
        .filter(|item| item.action == "keep")
        .filter_map(|item| item.new.as_deref().map(|new| (item.physical.as_str(), new)))
        .collect();

    let staging_dir = staging_root.join(crate::identity::safe_name(&action.instance_id));
    crate::atomic_fs::create_dir_all_synced(&staging_dir)?;
    let mut pending = Vec::new();
    let mut links = Vec::new();
    let mut unmanaged_dir_clears: Vec<PathBuf> = Vec::new();
    let mut files_ledger: BTreeMap<String, Value> = BTreeMap::new();
    let mut links_ledger: BTreeMap<String, Value> = BTreeMap::new();
    let mut entry_meta: BTreeMap<String, Value> = BTreeMap::new();
    let mut directories_ledger: BTreeMap<String, Value> = BTreeMap::new();
    let old_ledger = db.files_db(&action.instance_id)?;
    let strategy_switching = state
        .packages
        .get(&action.instance_id)
        .is_some_and(|info| info.strategy != action.strategy);
    let mut index = crate::ownership::load_or_rebuild(db, state)?;
    let initial_index = index.clone();
    let mut action_zip = ActionZipReader::new(&package_path);
    let entry_lookup: HashMap<(&str, &str), &crate::contract::Entry> = contract
        .entries
        .iter()
        .map(|item| ((item.instance_id.as_str(), item.path.as_str()), item))
        .collect();
    let precondition_lookup: HashMap<&str, usize> = {
        let mut map = HashMap::new();
        for (position, item) in action.preconditions.paths.iter().enumerate() {
            map.entry(item.path.as_str()).or_insert(position);
        }
        map
    };

    for entry in &action.entries {
        let physical = guard.check_target(&entry.physical)?;
        let physical_text = physical.to_string_lossy().to_string();
        if entry.kind == "link" {
            let target = entry
                .target
                .clone()
                .ok_or_else(|| xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", "链接缺少 target".to_string()))?;
            // 链接目标必须相对于安装前缀；absolute/越界目标在写入前拒绝。
            xpkg::validate_link_target(&entry.path, &target)?;
            let resolved = guard.check_target(
                &physical
                    .parent()
                    .unwrap_or_else(|| Path::new("/"))
                    .join(&target)
                    .to_string_lossy(),
            )?;
            let staged = staging_dir.join(&entry.path);
            if let Some(parent) = staged.parent() {
                crate::atomic_fs::create_dir_all_synced(parent)?;
            }
            crate::atomic_fs::remove_file_synced(&staged)?;
            symlink(&target, &staged).map_err(|e| xpkg::XpkgError::from_io_error("E_APPLY_FAILED", "apply", &e))?;
            let existing = crate::deployment_plan::optional_metadata(&physical)?;
            let precondition = action
                .preconditions
                .paths
                .iter()
                .find(|item| item.path == physical_text || item.path == entry.physical);
            check_entry_precondition(
                precondition,
                existing.as_ref(),
                &physical,
                &physical_text,
            )?;
            let managed_before = path_is_managed(&index, &physical_text);
            let mut reuse = false;
            let mut replace_existing = false;
            let mut expected_identity = None;
            if let Some(meta) = &existing {
                if meta.file_type().is_symlink() {
                    ensure_existing_link_safe(&guard, &physical)?;
                    let current = Some(
                        std::fs::read_link(&physical)
                            .map_err(|e| {
                                xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!(
                                    "无法读取链接 {}: {}",
                                    physical.display(),
                                    e
                                ))
                            })?
                            .to_string_lossy()
                            .to_string(),
                    );
                    reuse = !strategy_switching
                        && current.as_deref() == Some(target.as_str())
                        && (meta.permissions().mode() & 0o7777) as u32 == entry.mode
                        && meta.uid() == entry.uid
                        && meta.gid() == entry.gid;
                    if !reuse {
                        if managed_before {
                            tx.record_overwrite(&physical, true)?;
                        } else {
                            warn_unmanaged_overwrite("符号链接", &physical_text);
                        }
                        replace_existing = true;
                        expected_identity = Some((meta.dev(), meta.ino()));
                    }
                } else if meta.is_dir() {
                    if managed_before {
                        if action.remove.is_empty() {
                            require_empty_xpn_dir(db, &index, &physical_text)?;
                        }
                        tx.record_overwrite(&physical, true)?;
                    } else {
                        crate::warn!(
                            "覆盖既有外部/未记账目录 {} 为符号链接（XPN 接管，不备份/不保留原有目录内容）",
                            physical_text
                        );
                    }
                    replace_existing = true;
                    expected_identity = Some((meta.dev(), meta.ino()));
                } else if meta.is_file() {
                    if managed_before {
                        tx.record_overwrite(&physical, true)?;
                    } else {
                        warn_unmanaged_overwrite("普通文件", &physical_text);
                    }
                    replace_existing = true;
                    expected_identity = Some((meta.dev(), meta.ino()));
                } else {
                    return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                        "拒绝覆盖不支持的文件类型（仅 file/link/dir）: {}",
                        physical.display()
                    ));
                }
            }
            links_ledger.insert(entry.path.clone(), json!(target));
            let mut meta = json!({
                "mode": entry.mode,
                "uid": entry.uid,
                "gid": entry.gid,
                "mtime": entry.mtime,
            });
            meta["sha256"] = json!(xpkg::sha256_bytes(target.as_bytes()));
            meta["size"] = json!(target.len() as u64);
            meta["kind"] = json!("link");
            entry_meta.insert(entry.path.clone(), meta);
            crate::ownership::upsert_owned(
                &mut index,
                &physical_text,
                "link",
                &xpkg::sha256_bytes(target.as_bytes()),
                entry.mode as u64,
                entry.uid as u64,
                entry.gid as u64,
                &action.instance_id,
            );
            if !reuse {
                links.push((
                    staged,
                    physical,
                    resolved,
                    replace_existing,
                    expected_identity,
                ));
            }
            continue;
        }
        if entry.kind == "dir" {
            continue;
        }
        // GAP-IMPL-07：大文件成员流式写入 staging；O2-03 每 action 复用 ZIP 读取器；
        // O5-03 Contract/Precondition 使用借用索引避免每 entry O(E) 线性查找。
        let staged = staging_dir.join(&entry.path);
        let contract_entry = entry_lookup
            .get(&(action.instance_id.as_str(), entry.path.as_str()))
            .copied();
        let (actual, final_size) = stage_file_member(
            &action,
            entry,
            contract_entry,
            &package_path,
            &mut action_zip,
            &staging_dir,
        )?;
        let existing = crate::deployment_plan::optional_metadata(&physical)?;
        let precondition = match (
            precondition_lookup.get(physical_text.as_str()),
            precondition_lookup.get(entry.physical.as_str()),
        ) {
            (Some(left), Some(right)) => Some(&action.preconditions.paths[(*left).min(*right)]),
            (Some(position), None) | (None, Some(position)) => {
                Some(&action.preconditions.paths[*position])
            }
            (None, None) => None,
        };
        check_entry_precondition(
            precondition,
            existing.as_ref(),
            &physical,
            &physical_text,
        )?;
        let managed_before = path_is_managed(&index, &physical_text);
        let mut reuse = false;
        let mut replace_existing = false;
        let mut expected_identity = None;
        if let Some(meta) = &existing {
            if meta.file_type().is_symlink() {
                ensure_existing_link_safe(&guard, &physical)?;
                if managed_before {
                    tx.record_overwrite(&physical, true)?;
                } else {
                    warn_unmanaged_overwrite("符号链接", &physical_text);
                }
                replace_existing = true;
                expected_identity = Some((meta.dev(), meta.ino()));
            } else if meta.is_dir() {
                // IOD-006-R7：受管目录仅允许空且非共享目录替换为文件。
                // 未记账既有目录按负责人 2026-12-21 边界决策直接覆盖。
                if managed_before {
                    if action.remove.is_empty() {
                        require_empty_xpn_dir(db, &index, &physical_text)?;
                    }
                    tx.record_overwrite(&physical, true)?;
                } else {
                    crate::warn!(
                        "覆盖既有外部/未记账目录 {} 为普通文件（XPN 接管，不备份/不保留原有目录内容）",
                        physical_text
                    );
                }
                replace_existing = true;
                expected_identity = Some((meta.dev(), meta.ino()));
            } else if meta.is_file() {
                let same_digest = crate::xpkg::sha256_file(&physical).map_err(|error| {
                    xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!(
                        "无法读取已存在目标 {}: {}",
                        physical.display(),
                        error
                    ))
                })? == actual;
                reuse = !strategy_switching
                    && same_digest
                    && (meta.permissions().mode() & 0o7777) as u32 == entry.mode
                    && meta.uid() == entry.uid
                    && meta.gid() == entry.gid;
                if !reuse {
                    if managed_before {
                        tx.record_overwrite(&physical, true)?;
                    } else {
                        warn_unmanaged_overwrite("普通文件", &physical_text);
                    }
                    replace_existing = true;
                    expected_identity = Some((meta.dev(), meta.ino()));
                }
            } else {
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!(
                    "拒绝覆盖不支持的文件类型（仅 file/link/dir）: {}",
                    physical.display()
                ));
            }
        }
        files_ledger.insert(
            entry.path.clone(),
            json!({
                "sha256": actual,
                "size": final_size,
                "mode": entry.mode,
                "uid": entry.uid,
                "gid": entry.gid,
                "mtime": entry.mtime,
                "kind": "file",
            }),
        );
        entry_meta.insert(
            entry.path.clone(),
            json!({
                "sha256": actual,
                "size": final_size,
                "mode": entry.mode,
                "uid": entry.uid,
                "gid": entry.gid,
                "mtime": entry.mtime,
                "kind": "file",
            }),
        );
        crate::ownership::upsert_owned(
            &mut index,
            &physical_text,
            "file",
            &actual,
            entry.mode as u64,
            entry.uid as u64,
            entry.gid as u64,
            &action.instance_id,
        );
        if !reuse {
            let keep_candidate = match keep.get(entry.physical.as_str()).copied() {
                Some(path) if path.ends_with(".xpn-new") => Some(guard.check_target(path)?),
                _ => None,
            };
            let keep_source = match keep.get(entry.physical.as_str()).copied() {
                Some(path) if !path.ends_with(".xpn-new") => Some(guard.check_target(path)?),
                _ => None,
            };
            // 保留用户配置时新文件写入 `.xpn-new` 候选路径，而不是替换旧目标。
            let target_is_candidate = keep_candidate.is_some();
            pending.push(PendingFile {
                staging: staged,
                physical,
                mode: entry.mode,
                uid: entry.uid,
                gid: entry.gid,
                mtime: entry.mtime,
                replace_existing: replace_existing && !target_is_candidate,
                expected_identity: if target_is_candidate {
                    None
                } else {
                    expected_identity
                },
                keep_candidate,
                keep_source,
            });
        }
    }

    run_trigger(
        hooks,
        "post_stage",
        &HookRunContext {
            package: &package_path,
            staging_root,
            install_root,
            scan_paths: &scan_paths,
            guard,
        },
        hook_log,
    )?;
    run_trigger(
        hooks,
        "pre_commit",
        &HookRunContext {
            package: &package_path,
            staging_root,
            install_root,
            scan_paths: &scan_paths,
            guard,
        },
        hook_log,
    )?;
    let physical_to_path: BTreeMap<&str, &str> = action
        .entries
        .iter()
        .map(|entry| (entry.physical.as_str(), entry.path.as_str()))
        .collect();
    let mut conffile_paths = Vec::new();
    for item in &action.conffiles {
        if let Some(relative) = physical_to_path.get(item.physical.as_str()) {
            conffile_paths.push((*relative).to_string());
        }
    }
    let preliminary_directories = action
        .directories
        .iter()
        .map(|directory| {
            let relative = if directory.physical == action.physical_prefix {
                "/".to_string()
            } else {
                directory
                    .physical
                    .strip_prefix(&format!("{}/", action.physical_prefix))
                    .unwrap_or(&directory.physical)
                    .to_string()
            };
            json!({
                "path": relative,
                "mode": directory.mode,
                "uid": directory.uid,
                "gid": directory.gid,
            })
        })
        .collect::<Vec<_>>();
    let preliminary = json!({
        "spec": xpkg::SPEC_VERSION,
        "type": "file-ledger",
        "instance_id": action.instance_id,
        "root": install_root.to_string_lossy(),
        "logical_prefix": action.logical_prefix,
        "physical_prefix": action.physical_prefix,
        "manager": "tar",
        "files": files_ledger.clone(),
        "links": links_ledger.clone(),
        "conffiles": serde_json::Map::new(),
        "directories": preliminary_directories,
        "operation_id": tx.id(),
    });
    let preliminary = {
        let mut value = preliminary;
        crate::persistence::finalize_ledger_digest(&mut value);
        value
    };
    if strategy_switching && old_ledger["manager"].as_str() == Some("deb") {
        // OPT-S-004：deb→tar 策略切换的旧 deb 删除面必须在 tx.prepare/卸载前 guard，
        // 失败时不得留下需要再次触碰根外路径才能恢复的事务。
        let old_root = PathBuf::from(old_ledger["root"].as_str().unwrap_or("/"));
        let old_guard = PathGuard::new(&old_root)?;
        crate::install::guard_old_deb_write_paths(
            db,
            &old_ledger,
            &action.instance_id,
            &old_root,
            &old_guard,
        )?;
    }
    tx.prepare(
        db,
        &action.instance_id,
        &action.action,
        &action.strategy,
        install_root,
        &action.logical_prefix,
        preliminary,
    )?;
    if state
        .packages
        .get(&action.instance_id)
        .is_some_and(|info| info.strategy != action.strategy)
    {
        crate::install::strategy_switch(db, state, &action.instance_id, &action.strategy)?;
        // 旧策略卸载会移除旧文件；在提交前重新观测目标身份，避免把
        // 本事务自身删除误判为外部替换/消失。
        for file in &mut pending {
            let destination = file
                .keep_candidate
                .clone()
                .unwrap_or_else(|| file.physical.clone());
            match std::fs::symlink_metadata(&destination) {
                Ok(meta) => {
                    file.replace_existing = true;
                    file.expected_identity = Some((meta.dev(), meta.ino()));
                }
                Err(_) => {
                    file.replace_existing = false;
                    file.expected_identity = None;
                }
            }
        }
        for (_, physical, _, replace_existing, expected_identity) in &mut links {
            match std::fs::symlink_metadata(physical.as_path()) {
                Ok(meta) => {
                    *replace_existing = true;
                    *expected_identity = Some((meta.dev(), meta.ino()));
                }
                Err(_) => {
                    *replace_existing = false;
                    *expected_identity = None;
                }
            }
        }
    }

    for path in &action.remove {
        let checked = guard.check_removal(path)?;
        let checked_text = checked.to_string_lossy().to_string();
        // OPT-S-001：升级/重装的删除集不能删除其他活动 owner 仍拥有的共享文件；
        // 仅解除本实例的 owner 引用（在下方索引收尾处完成）。
        if crate::ownership::entry_owners(&index, &checked_text)
            .iter()
            .any(|owner| owner != &action.instance_id)
        {
            continue;
        }
        crate::atomic_fs::remove_file_synced_in(install_root, &checked)
            .map_err(|error| xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &error, format!("无法删除 {}: {}", path, error)))?;
    }
    for entry in &action.entries {
        if entry.kind == "dir" {
            continue;
        }
        let physical = guard.check_target(&entry.physical)?;
        if physical.is_dir() {
            let physical_text = physical.to_string_lossy().to_string();
            if !path_is_managed(&initial_index, &physical_text) {
                if !unmanaged_dir_clears.contains(&physical) {
                    unmanaged_dir_clears.push(physical);
                }
                continue;
            }
            let mut entries = std::fs::read_dir(&physical)
                .map_err(|error| xpkg::XpkgError::io_categorized("E_APPLY_FAILED", "apply", &error, format!("无法读取目录 {}: {}", physical.display(), error)))?;
            if entries.next().is_some() {
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!("目录冲突: {} 非空，拒绝替换为文件", physical.display()));
            }
        }
    }

    // M3：entries[].kind=dir 显式目录与 directories[] 都按各自声明执行。
    // 同一相对路径若两处元数据不一致，计划本身矛盾，必须拒绝而不是任选其一。
    let mut explicit_dirs: BTreeMap<String, (u32, u32, u32, String)> = BTreeMap::new();
    for entry in action.entries.iter().filter(|entry| entry.kind == "dir") {
        let key = entry.path.clone();
        if let Some((mode, uid, gid, physical)) = explicit_dirs.insert(
            key.clone(),
            (entry.mode, entry.uid, entry.gid, entry.physical.clone()),
        ) {
            if (mode, uid, gid) != (entry.mode, entry.uid, entry.gid) || physical != entry.physical
            {
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!("目录条目元数据冲突: {}", key));
            }
        }
    }
    // IOD-006-R6/R7/R9 与负责人 2026-12-21 边界决策：目录引用与属性按
    // install_root 当前状态统一处理；未记账既有目录直接接管，仅输出 warning。
    let mut declared_dirs: BTreeMap<String, (String, u32, u32, u32)> = BTreeMap::new();
    for directory in &action.directories {
        let relative = if directory.physical == action.physical_prefix {
            "/".to_string()
        } else {
            directory
                .physical
                .strip_prefix(&format!("{}/", action.physical_prefix))
                .map(str::to_string)
                .ok_or_else(|| {
                    xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!("目录不在实例前缀内: {}", directory.physical))
                })?
        };
        if let Some((mode, uid, gid, _)) = explicit_dirs.get(&relative) {
            if (*mode, *uid, *gid) != (directory.mode, directory.uid, directory.gid) {
                return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", format!("目录条目与 directories[] 元数据冲突: {}", relative));
            }
        }
        declared_dirs.insert(
            relative,
            (
                directory.physical.clone(),
                directory.mode,
                directory.uid,
                directory.gid,
            ),
        );
    }
    for (relative, (mode, uid, gid, physical)) in &explicit_dirs {
        declared_dirs
            .entry(relative.clone())
            .or_insert_with(|| (physical.clone(), *mode, *uid, *gid));
    }
    let mut declared_dirs: Vec<_> = declared_dirs.into_iter().collect();
    declared_dirs.sort_by_key(|(_, (physical, _, _, _))| physical.len());
    for (relative, (physical_text, mode, uid, gid)) in declared_dirs {
        if physical_text == action.physical_prefix && relative != "/" {
            // 实例根可能在同一物理前缀下；仍按 install node 处理。
        }
        let path = guard.check_directory(&physical_text)?;
        let existing = crate::deployment_plan::optional_metadata(&path)?;
        let existing_entry = crate::ownership::entry(&index, &physical_text).cloned();
        match existing {
            Some(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
                use std::os::unix::fs::{MetadataExt, PermissionsExt};
                let actual_mode = (meta.permissions().mode() & 0o7777) as u32;
                let actual = (actual_mode, meta.uid(), meta.gid());
                if relative == "/" {
                    // 已存在的实例根是调用方容器，不改变其权限/owner。
                    directories_ledger.insert(
                        relative.clone(),
                        json!({"path": relative, "mode": actual.0, "uid": actual.1, "gid": actual.2}),
                    );
                    crate::ownership::upsert_directory(
                        &mut index,
                        &physical_text,
                        actual.0 as u64,
                        actual.1 as u64,
                        actual.2 as u64,
                        &action.instance_id,
                    );
                    continue;
                }
                let prior_owners = existing_entry
                    .as_ref()
                    .map(|entry| {
                        entry["owners"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let external = existing_entry.is_none() || prior_owners.is_empty();
                let shared = prior_owners.len() > 1;
                if external {
                    crate::warn!(
                        "覆盖既有外部/未记账目录属性 {} ({}:{} mode {:o} -> {}:{} mode {:o})（XPN 接管，不备份/不保留原有目录）",
                        physical_text,
                        actual.1,
                        actual.2,
                        actual.0,
                        uid,
                        gid,
                        mode
                    );
                }
                if actual != (mode, uid, gid) {
                    if !external {
                        tx.record_overwrite(&path, true)?;
                    }
                    tx.sync_all()?;
                    if !external && shared {
                        crate::info!(
                            "  日志: 覆盖共享目录属性 {} ({}:{} mode {:o} -> {}:{} mode {:o})",
                            physical_text,
                            actual.1,
                            actual.2,
                            actual.0,
                            uid,
                            gid,
                            mode
                        );
                    }
                    crate::atomic_fs::set_meta_in(install_root, &path, mode, uid, gid, None)?;
                }
                crate::ownership::upsert_directory(
                    &mut index,
                    &physical_text,
                    mode as u64,
                    uid as u64,
                    gid as u64,
                    &action.instance_id,
                );
                directories_ledger.insert(
                    relative.clone(),
                    json!({"path": relative, "mode": mode, "uid": uid, "gid": gid}),
                );
            }
            Some(meta) => {
                // IOD-006-R7：文件/链接→目录允许覆盖；符号链接必须安全。
                if meta.file_type().is_symlink() {
                    ensure_existing_link_safe(&guard, &path)?;
                }
                let managed_before = path_is_managed(&index, &physical_text);
                if managed_before {
                    tx.record_overwrite(&path, true)?;
                } else {
                    warn_unmanaged_overwrite(
                        if meta.file_type().is_symlink() {
                            "符号链接"
                        } else if meta.is_file() {
                            "普通文件"
                        } else {
                            "对象"
                        },
                        &physical_text,
                    );
                }
                tx.sync_all()?;
                crate::atomic_fs::replace_with_directory(
                    install_root,
                    &path,
                    (meta.dev(), meta.ino()),
                    mode,
                    uid,
                    gid,
                )?;
                crate::ownership::upsert_directory(
                    &mut index,
                    &physical_text,
                    mode as u64,
                    uid as u64,
                    gid as u64,
                    &action.instance_id,
                );
                directories_ledger.insert(
                    relative.clone(),
                    json!({"path": relative, "mode": mode, "uid": uid, "gid": gid}),
                );
            }
            None => {
                crate::atomic_fs::create_dir_all_synced_in(install_root, &path)?;
                crate::atomic_fs::set_meta_in(install_root, &path, mode, uid, gid, None)?;
                crate::ownership::upsert_directory(
                    &mut index,
                    &physical_text,
                    mode as u64,
                    uid as u64,
                    gid as u64,
                    &action.instance_id,
                );
                directories_ledger.insert(
                    relative.clone(),
                    json!({"path": relative, "mode": mode, "uid": uid, "gid": gid}),
                );
            }
        }
    }
    for dir_path in &unmanaged_dir_clears {
        let checked = guard.check_removal(&dir_path.to_string_lossy())?;
        crate::atomic_fs::remove_dir_all_synced_in(install_root, &checked)?;
        for file in &mut pending {
            if file.physical.as_path() == dir_path.as_path() {
                file.replace_existing = false;
                file.expected_identity = None;
            }
        }
        for (_, physical, _, replace_existing, expected_identity) in &mut links {
            if physical.as_path() == dir_path.as_path() {
                *replace_existing = false;
                *expected_identity = None;
            }
        }
    }
    for file in pending {
        let destination = file
            .keep_candidate
            .clone()
            .unwrap_or_else(|| file.physical.clone());
        // GAP-IMPL-09：目录 fd + renameat2；目标不存在用 NOREPLACE，存在用
        // EXCHANGE 原子替换并校验换出的旧对象身份，不产生删除-重命名窗口。
        crate::atomic_fs::replace_from_staging(
            install_root,
            &file.staging,
            &destination,
            file.replace_existing,
            file.expected_identity,
            file.mode,
            file.uid,
            file.gid,
            Some(file.mtime),
            false,
        )?;
        if let Some(source) = &file.keep_source {
            if source.is_file() {
                crate::atomic_fs::copy_file_synced_in(install_root, source, &file.physical).map_err(|e| {
                    xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", format!(
                        "无法恢复用户配置 {} -> {}: {}",
                        source.display(),
                        file.physical.display(),
                        e
                    ))
                })?;
            }
        }
    }
    crate::install::restore_strategy_conffiles(
        db,
        &action.instance_id,
        Path::new(&action.physical_prefix),
    )?;
    for (staged, physical, resolved, replace_existing, expected_identity) in links {
        // 解析后的链接目标必须仍位于安装根内，防止 `..` 或父目录链接越界。
        guard.check_target(&resolved.to_string_lossy())?;
        crate::atomic_fs::replace_from_staging(
            install_root,
            &staged,
            &physical,
            replace_existing,
            expected_identity,
            0o777,
            0,
            0,
            None,
            true,
        )?;
    }

    for item in &action.conffiles {
        if item.action == "keep" {
            if let Some(relative) = physical_to_path.get(item.physical.as_str()) {
                let physical = Path::new(&item.physical);
                let sha = xpkg::sha256_file(physical).map_err(|error| {
                    xpkg::XpkgError::new_categorized(
                        "E_APPLY_FAILED",
                        "apply",
                        format!("无法读取保留 conffile {}: {}", item.physical, error.message),
                    )
                })?;
                let metadata = std::fs::symlink_metadata(physical).map_err(|error| {
                    xpkg::XpkgError::new_categorized(
                        "E_APPLY_FAILED",
                        "apply",
                        format!("无法观测保留 conffile {}: {}", item.physical, error),
                    )
                })?;
                if let Some(meta) = files_ledger.get_mut(*relative) {
                    meta["sha256"] = json!(sha);
                    meta["size"] = json!(metadata.len());
                }
                crate::ownership::upsert_owned(
                    &mut index,
                    &item.physical,
                    "file",
                    &sha,
                    (metadata.permissions().mode() & 0o7777) as u64,
                    metadata.uid() as u64,
                    metadata.gid() as u64,
                    &action.instance_id,
                );
            }
        }
    }
    let mut conffiles_ledger = serde_json::Map::new();
    for relative in &conffile_paths {
        let Some(meta) = entry_meta.get(relative) else {
            continue;
        };
        let initial = meta["sha256"].as_str().unwrap_or("").to_string();
        let live = files_ledger
            .get(relative)
            .and_then(|entry| entry["sha256"].as_str())
            .unwrap_or(&initial)
            .to_string();
        let state = if live == initial {
            "pristine"
        } else {
            "modified"
        };
        conffiles_ledger.insert(
            relative.clone(),
            json!({
                "sha256_initial": initial,
                "sha256_current": live,
                "mode": meta["mode"],
                "uid": meta["uid"],
                "gid": meta["gid"],
                "state": state,
                "action_on_remove": "keep",
            }),
        );
    }
    // 重装/升级后不再声明或已迁往新物理路径的旧条目解除本实例 owner 引用。
    let old_root = PathBuf::from(old_ledger["root"].as_str().unwrap_or("/"));
    let old_prefix = old_ledger["logical_prefix"].as_str().unwrap_or("/");
    let new_dirs: BTreeSet<String> = directories_ledger.keys().cloned().collect();
    for relative in old_ledger["files"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, _)| key)
        .chain(
            old_ledger["links"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(key, _)| key),
        )
    {
        let Ok(old_physical) =
            crate::profile::physical_path(&old_root, old_prefix, relative)
        else {
            continue;
        };
        let retained = (files_ledger.contains_key(relative)
            || links_ledger.contains_key(relative)
            || new_dirs.contains(relative))
            && crate::profile::physical_path(install_root, &action.logical_prefix, relative)
                .is_ok_and(|new_physical| new_physical == old_physical);
        if !retained {
            crate::ownership::remove_owner(
                &mut index,
                &old_physical.to_string_lossy(),
                &action.instance_id,
            );
        }
    }
    for directory in old_ledger["directories"].as_array().into_iter().flatten() {
        let relative = directory["path"].as_str().unwrap_or("/");
        let old_physical = if relative == "/" {
            crate::profile::physical_prefix(&old_root, old_prefix)
        } else {
            crate::profile::physical_path(&old_root, old_prefix, relative)
        };
        let Ok(old_physical) = old_physical else {
            continue;
        };
        let new_physical = if relative == "/" {
            crate::profile::physical_prefix(install_root, &action.logical_prefix)
        } else {
            crate::profile::physical_path(install_root, &action.logical_prefix, relative)
        };
        let retained = (new_dirs.contains(relative)
            || files_ledger.contains_key(relative)
            || links_ledger.contains_key(relative))
            && new_physical.is_ok_and(|new_physical| new_physical == old_physical);
        if !retained {
            crate::ownership::remove_owner(
                &mut index,
                &old_physical.to_string_lossy(),
                &action.instance_id,
            );
        }
    }
    crate::log::trace(&format!("实例目录集合: {:?}; 所有权索引: {}", new_dirs, index));
    crate::persistence::save_ownership_index(db, &index)?;
    let mut ledger = json!({
        "spec": xpkg::SPEC_VERSION,
        "type": "file-ledger",
        "instance_id": action.instance_id,
        "root": install_root.to_string_lossy(),
        "logical_prefix": action.logical_prefix,
        "physical_prefix": action.physical_prefix,
        "manager": "tar",
        "files": files_ledger,
        "links": links_ledger,
        "conffiles": conffiles_ledger,
        "directories": directories_ledger.into_values().collect::<Vec<_>>(),
        "operation_id": tx.id(),
    });
    crate::persistence::finalize_ledger_digest(&mut ledger);
    crate::persistence::save_ledger_ref(db, &action.instance_id, &ledger)?;
    tx.finish_package(db, &action.instance_id, ledger.clone())?;
    let mut drift = Vec::new();
    for entry in &action.entries {
        let expected = if entry.kind == "link" {
            links_ledger
                .get(&entry.path)
                .and_then(Value::as_str)
                .map(|target| format!("link:{}", target))
                .unwrap_or_else(|| format!("link:{}", entry.target.clone().unwrap_or_default()))
        } else if entry.kind == "dir" {
            "dir".to_string()
        } else {
            files_ledger
                .get(&entry.path)
                .and_then(|meta| meta["sha256"].as_str())
                .map(|hash| format!("sha256:{}", hash))
                .unwrap_or_else(|| {
                    format!("sha256:{}", entry.sha256_final.clone().unwrap_or_default())
                })
        };
        let actual = match deployment_plan::observe(&entry.physical) {
            Ok(actual) => actual,
            Err(error) => {
                // 目标 mode 不含 owner 读权限（例如非 root 安装 mode 0000）时
                // 无法重算摘要；按元数据大小与已提交账本比对，记录为未漂移。
                let meta = crate::deployment_plan::optional_metadata(Path::new(&entry.physical));
                let recorded_size = files_ledger
                    .get(&entry.path)
                    .and_then(|meta| meta["size"].as_u64());
                match meta {
                    Ok(Some(meta))
                        if meta.is_file()
                            && !meta.file_type().is_symlink()
                            && recorded_size == Some(meta.len()) =>
                    {
                        expected.clone()
                    }
                    Ok(_) => format!("unobservable:{}", error.message),
                    Err(meta_error) => format!(
                        "unobservable:{}; {}",
                        error.message, meta_error.message
                    ),
                }
            }
        };
        if actual != expected {
            drift.push(json!({
                "path": entry.physical,
                "expected": expected,
                "actual": actual,
                "kind": "modified",
                "attributed_to": format!("{}:post_install", action.instance_id),
            }));
        }
    }
    if !drift.is_empty() {
        let path = db.dir.join("operations").join(tx.id()).join("drift.json");
        crate::action::write_json_atomic(&path, &json!(drift))?;
    }
    Ok(ledger)
}

fn resolve_package(
    verified: &crate::trustgate::VerifiedMedia,
    package: &PackageSpec,
) -> Result<PathBuf> {
    verified
        .package_path(&package.instance_id)
        .map(Path::to_path_buf)
}

fn read_member(package: &Path, member: &str) -> Result<Vec<u8>> {
    xpkg::read_archive_member(package, member, xpkg::MAX_ARCHIVE_MEMBER_SIZE).map_err(|error| {
        if error.code == "E_PERMISSION_DENIED" {
            error
        } else {
            xpkg::XpkgError::new_categorized("E_APPLY_FAILED", "apply", error.message)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn precondition(path: &Path) -> deployment_plan::PreconditionPath {
        deployment_plan::PreconditionPath {
            path: path.to_string_lossy().to_string(),
            kind: "absent".to_string(),
            expected: "absent".to_string(),
        }
    }

    #[test]
    fn stage_dir_entry_is_not_materialized_by_stage_helper() {
        let entry = deployment_plan::PlanEntry {
            path: "share/empty".to_string(),
            physical: "/tmp/root/share/empty".to_string(),
            kind: "dir".to_string(),
            mode: 0o755,
            uid: 0,
            gid: 0,
            sha256_final: None,
            size_final: None,
            mtime: 0,
            substitute: false,
            target: None,
        };
        let error = deployment_plan::ensure_dir_entries_deferred(&[entry]).unwrap_err();
        assert!(error.message.contains("显式 dir"));
        assert!(error.message.contains("install/apply"));
        assert!(error.message.contains("install/apply"));
    }

    #[test]
    fn post_lock_revalidation_permits_state_root_creation_but_rejects_new_targets() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        fs::create_dir_all(root.join(".xpn")).unwrap();
        let guard = PathGuard::new(&root).unwrap();

        // 创建 `.xpn` 使 install_root 从 absent 变成 dir，这是命令自身副作用。
        validate_precondition_after_lock(&precondition(&root), &guard, &root).unwrap();

        // 外部在预检后创建的目标必须被再次观测拒绝。
        let created = root.join("opt/mvp/bin/app");
        fs::create_dir_all(created.parent().unwrap()).unwrap();
        fs::write(&created, b"racer").unwrap();
        let error =
            validate_precondition_after_lock(&precondition(&created), &guard, &root).unwrap_err();
        assert!(error.message.contains("precondition 不满足"));

        // 仍不存在的目标继续通过。
        let missing = root.join("opt/mvp/share/missing");
        validate_precondition_after_lock(&precondition(&missing), &guard, &root).unwrap();
    }

    #[test]
    fn deb_conffile_observation_missing_and_non_file_are_errors() {
        let temp = tempfile::tempdir().unwrap();
        let missing = temp.path().join("etc/missing.conf");
        let error = observe_deb_conffile(&missing).unwrap_err();
        assert_eq!(error.code, "E_APPLY_FAILED");
        assert!(error.message.contains("无法观测 deb conffile"), "{}", error.message);

        let directory = temp.path().join("etc/dir.conf");
        fs::create_dir_all(&directory).unwrap();
        let error = observe_deb_conffile(&directory).unwrap_err();
        assert_eq!(error.code, "E_APPLY_FAILED");
        assert!(error.message.contains("不是普通文件"), "{}", error.message);

        let target = temp.path().join("real.conf");
        fs::write(&target, b"content\n").unwrap();
        let link = temp.path().join("etc/link.conf");
        fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let error = observe_deb_conffile(&link).unwrap_err();
        assert!(
            error.message.contains("不是普通文件"),
            "{}",
            error.message
        );
    }

    #[test]
    fn deb_conffile_observation_propagates_read_error_for_eio_like_path() {
        let mem = Path::new("/proc/self/mem");
        if !mem.is_file() {
            return;
        }
        // /proc/self/mem 是普通文件但偏移 0 读取返回 EIO；必须作为结构化错误传播。
        if std::fs::read(mem).is_ok() {
            return;
        }
        let error = observe_deb_conffile(mem).unwrap_err();
        assert_eq!(error.code, "E_APPLY_FAILED");
        assert!(
            error.message.contains("无法读取 deb conffile"),
            "{}",
            error.message
        );
    }

    #[test]
    fn action_zip_reader_reuses_single_archive_for_multiple_members() {
        let temp = tempfile::tempdir().unwrap();
        let package = temp.path().join("multi.zxp");
        {
            let file = std::fs::File::create(&package).unwrap();
            let mut writer = zip::ZipWriter::new(file);
            let options = zip::write::SimpleFileOptions::default();
            writer.start_file("payload/a.txt", options).unwrap();
            use std::io::Write;
            writer.write_all(b"a\n").unwrap();
            writer.start_file("payload/b.txt", options).unwrap();
            writer.write_all(b"b\n").unwrap();
            writer.set_comment("zxp/4").unwrap();
            writer.finish().unwrap();
        }
        let mut reader = ActionZipReader::new(&package);
        {
            let archive = reader.archive().unwrap();
            let mut member = archive.by_name("payload/a.txt").unwrap();
            let mut data = Vec::new();
            std::io::Read::read_to_end(&mut member, &mut data).unwrap();
            assert_eq!(data, b"a\n");
        }
        {
            let archive = reader.archive().unwrap();
            let mut member = archive.by_name("payload/b.txt").unwrap();
            let mut data = Vec::new();
            std::io::Read::read_to_end(&mut member, &mut data).unwrap();
            assert_eq!(data, b"b\n");
        }
        assert_eq!(reader.opens, 1);
    }
}
