//! 契约安装预检：目标兼容、前置项、依赖与环境绑定。
//!
//! AD-001 只有 contract 安装路径；本模块把冻结基线要求的目标机检查重新
//! 绑定到可信介质（index + lock + contract），并在派生计划阶段完成。
//! 预检只读介质与宿主环境，不创建状态目录、不取部署锁、不写 history。

use crate::contract::Contract;
use crate::index::IndexEntry;
use crate::state::State;
use crate::xpkg::{self, Result, XpkgError};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub struct MediaFacts {
    pub order: Vec<String>,
    pub dependencies: BTreeMap<String, BTreeMap<String, String>>,
    pub ranges: BTreeMap<String, BTreeMap<String, String>>,
    pub detected_versions: BTreeMap<String, String>,
    pub build_configs: BTreeMap<String, Value>,
    pub named_environments: std::collections::BTreeSet<String>,
}

/// 读取并校验介质内的 index/lock，完成全部只读兼容性判定。
pub fn verify(contract: &Contract, media_root: &Path, state: &State) -> Result<MediaFacts> {
    verify_inner(contract, media_root, state).map_err(XpkgError::preflight_error)
}

fn verify_inner(contract: &Contract, media_root: &Path, state: &State) -> Result<MediaFacts> {
    let index = crate::resolve::load_index(media_root)?;
    let lock_path = media_root.join("xp_lock.json");
    if !lock_path.is_file() {
        return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!(
            "介质缺少 xp_lock.json，无法完成安装预检: {}",
            media_root.display()
        ));
    }
    let lock: Value = crate::action::read_json(&lock_path)?;
    if lock.get("release").is_some() && index.get("release") != lock.get("release") {
        return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", "index 与 lock 的 release 宣称不一致".to_string());
    }
    let selected = crate::resolve::selected_entries_with_ids(&index, &lock)?;
    let order: Vec<String> = serde_json::from_value(lock["install_order"].clone())
        .map_err(|e| XpkgError::io_categorized("E_PREFLIGHT_FAILED", "preflight", &e, format!("lock install_order 非法: {}", e)))?;
    let entries: BTreeMap<String, IndexEntry> = selected.into_iter().collect();
    let catalog = load_catalog(media_root)?;
    let bindings: Vec<Value> = match lock.get("environment_bindings") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", "lock environment_bindings 必须是数组（零兼容）".to_string()),
    };

    // 契约只能覆盖介质 lock 已解析的实例，不能引入额外包。
    for package in &contract.packages {
        let entry = entries.get(&package.instance_id).ok_or_else(|| {
            XpkgError::new_categorized("E_PREFLIGHT_FAILED", "preflight", format!(
                "契约实例不在 lock 解析结果中: {}",
                package.instance_id
            ))
        })?;
        if entry.file != package.file || entry.sha256 != package.sha256 {
            return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!(
                "契约实例与 lock 解析结果不一致: {}",
                package.instance_id
            ));
        }
    }

    // 目标系统/架构/libc/loader/cpp ABI 兼容性。
    for (instance_id, entry) in &entries {
        if entry.target.is_none() {
            continue;
        }
        let package_path = crate::index::source_package_path(media_root, entry, &index)?;
        crate::install::check_target(entry, &package_path)
            .map_err(|error| XpkgError::new_categorized("E_PREFLIGHT_FAILED", "preflight", format!("{}: {}", instance_id, error.message)))?;
    }

    // 前置项（系统包或探测类环境）。
    let prerequisites: Vec<IndexEntry> = entries.values().cloned().collect();
    let (problems, _missing) = crate::install::check_prerequisites(&prerequisites, &catalog);
    if !problems.is_empty() {
        return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!("安装前置项不满足:\n{}", problems.join("\n")));
    }

    // 系统环境绑定必须在本机成立（root/探测文件/版本）。
    let mut detected_versions = BTreeMap::new();
    for binding in &bindings {
        let id = binding["instance_id"].as_str().unwrap_or("?");
        let detected =
            crate::install::probe_system_binding_unchecked(binding, &catalog).map_err(|error| {
                if error.is_coded() {
                    error
                } else {
                    XpkgError::new_categorized("E_PREFLIGHT_FAILED", "preflight", format!("lock 系统绑定 {}: {}", id, error.message))
                }
            })?;
        if let Some(version) = detected {
            detected_versions.insert(id.to_string(), version);
        }
    }

    let (dependencies, ranges) = resolve_dependencies(&order, &entries, &bindings, state)?;
    validate_environment_constraints(&dependencies, &ranges, &bindings, &detected_versions)?;
    let build_configs = entries
        .iter()
        .map(|(id, entry)| (id.clone(), entry.build_config.clone()))
        .collect();
    let named_environments = bindings
        .iter()
        .filter(|binding| binding["definition"]["version_kind"].as_str() == Some("named"))
        .filter_map(|binding| binding["instance_id"].as_str().map(str::to_string))
        .collect();
    Ok(MediaFacts {
        order,
        dependencies,
        ranges,
        detected_versions,
        build_configs,
        named_environments,
    })
}

fn validate_environment_constraints(
    dependencies: &BTreeMap<String, BTreeMap<String, String>>,
    ranges: &BTreeMap<String, BTreeMap<String, String>>,
    bindings: &[Value],
    detected_versions: &BTreeMap<String, String>,
) -> Result<()> {
    let mut contributors: BTreeMap<String, Vec<(String, String, String)>> = BTreeMap::new();
    for (instance_id, logical_deps) in dependencies {
        let instance_ranges = ranges.get(instance_id);
        for (logical, target) in logical_deps {
            if !target.starts_with("system:") && !target.contains("/system:") {
                continue;
            }
            let range = instance_ranges
                .and_then(|items| items.get(logical))
                .cloned()
                .unwrap_or_default();
            contributors.entry(target.clone()).or_default().push((
                instance_id.clone(),
                logical.clone(),
                range,
            ));
        }
    }
    for (binding_id, items) in &contributors {
        let binding = bindings
            .iter()
            .find(|binding| binding["instance_id"].as_str() == Some(binding_id.as_str()))
            .ok_or_else(|| {
                crate::xpkg::coded_err(
                    "E_BINDING_INVALID",
                    "dependency",
                    Some(&crate::xpkg::binding_pointer(binding_id, "instance_id")),
                    format!("缺少系统环境绑定 {}", binding_id),
                )
            })?;
        let version_kind = binding["definition"]["version_kind"]
            .as_str()
            .unwrap_or("");
        let raw_ranges: Vec<String> = items
            .iter()
            .map(|(_, _, raw)| raw.clone())
            .collect();
        let expected = match crate::range::expected_binding_version(version_kind, &raw_ranges) {
            Ok(value) => value,
            Err(crate::range::BindingExpectedError::NamedMismatch) => {
                let normalized: Vec<String> = raw_ranges
                    .iter()
                    .map(|raw| raw.trim().to_string())
                    .collect();
                return Err(crate::xpkg::coded_err(
                    "E_BINDING_INVALID",
                    "dependency",
                    Some(&crate::xpkg::binding_pointer(binding_id, "expected_version")),
                    format!(
                        "环境绑定 {} 的 named 名称约束不一致: {:?}",
                        binding_id, normalized
                    ),
                ));
            }
            Err(crate::range::BindingExpectedError::Normalize(error))
            | Err(crate::range::BindingExpectedError::Intersect(error)) => {
                return Err(crate::xpkg::coded_err(
                    "E_BINDING_INVALID",
                    "dependency",
                    Some(&crate::xpkg::binding_pointer(binding_id, "expected_version")),
                    format!("环境绑定 {} 的 range 非法: {}", binding_id, error),
                ));
            }
            Err(crate::range::BindingExpectedError::Unsatisfiable(normalized)) => {
                return Err(crate::xpkg::coded_err(
                    "E_BINDING_INVALID",
                    "dependency",
                    Some(&crate::xpkg::binding_pointer(binding_id, "expected_version")),
                    format!(
                        "共享环境 {} 的 range 交集为空，拒绝提交冲突 Binding: {:?}",
                        binding_id, normalized
                    ),
                ));
            }
        };
        if binding["expected_version"].as_str() != Some(expected.as_str()) {
            return Err(crate::xpkg::coded_err(
                "E_BINDING_INVALID",
                "dependency",
                Some(&crate::xpkg::binding_pointer(binding_id, "expected_version")),
                format!(
                    "环境绑定 {} expected_version 与共享 range 规范化结果不一致: {:?} != {:?}",
                    binding_id, binding["expected_version"], expected
                ),
            ));
        }
        if version_kind == "semver" {
            let detected = detected_versions.get(binding_id).ok_or_else(|| {
                crate::xpkg::coded_err(
                    "E_BINDING_INVALID",
                    "dependency",
                    Some(&crate::xpkg::binding_pointer(binding_id, "detected_version")),
                    format!("环境绑定 {} 缺少实测 detected_version", binding_id),
                )
            })?;
            for (instance_id, logical, raw) in items {
                if !crate::range::range_satisfies(detected, raw) {
                    return Err(crate::xpkg::coded_err(
                        "E_BINDING_INVALID",
                        "dependency",
                        Some(&crate::xpkg::binding_pointer(binding_id, "detected_version")),
                        format!(
                            "实例 {} 的系统依赖 {} 要求 {}，实际 detected_version={}",
                            instance_id, logical, raw, detected
                        ),
                    ));
                }
            }
        }
    }
    Ok(())
}

fn load_catalog(media_root: &Path) -> Result<BTreeMap<String, Value>> {
    let path = media_root.join("environments.json");
    if !path.is_file() {
        return Ok(BTreeMap::new());
    }
    let catalog: Value = crate::action::read_json(&path)?;
    if catalog["spec"].as_str() != Some(xpkg::SPEC_VERSION) || catalog["type"] != "environments" {
        return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!("环境目录 spec/type 不符: {}", path.display()));
    }
    let mut catalog: BTreeMap<String, Value> = catalog["environments"]
        .as_object()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .collect();
    // index 会把环境定义按 `<source_id>:<name>` 作用域化；前置项按裸名引用，
    // 因此补充 name 别名（作用域键保持优先）。
    let aliases: Vec<(String, Value)> = catalog
        .values()
        .filter_map(|definition| {
            definition["name"]
                .as_str()
                .map(|name| (name.to_string(), definition.clone()))
        })
        .collect();
    for (name, definition) in aliases {
        catalog.entry(name).or_insert(definition);
    }
    Ok(catalog)
}

type DependencyMaps = (
    BTreeMap<String, BTreeMap<String, String>>,
    BTreeMap<String, BTreeMap<String, String>>,
);

fn resolve_dependencies(
    order: &[String],
    entries: &BTreeMap<String, IndexEntry>,
    bindings: &[Value],
    state: &State,
) -> Result<DependencyMaps> {
    let position: BTreeMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(index, id)| (id.as_str(), index))
        .collect();
    let mut dependencies = BTreeMap::new();
    let mut ranges = BTreeMap::new();
    for (instance_id, entry) in entries {
        let mut resolved = BTreeMap::new();
        let mut entry_ranges = BTreeMap::new();
        for (name, dependency) in &entry.dependencies {
            let declared = crate::xpkg::dependency_scope(
                &crate::xpkg::Xpkg {
                    dependency_scopes: entry.dependency_scopes.clone(),
                    ..Default::default()
                },
                name,
                dependency,
            );
            let private = if declared.as_deref() == Some("shared") {
                None
            } else {
                crate::xpkg::instance_scope(instance_id)
                    .map(str::to_string)
                    .or_else(|| {
                        declared
                            .filter(|scope| scope == "private")
                            .map(|_| entry.name.clone())
                    })
            };
            let mut candidates: Vec<String> = Vec::new();
            if dependency.provider == "system" {
                for binding in bindings {
                    if binding["name"] == *name && binding["scope"].as_str() == private.as_deref() {
                        if let Some(id) = binding["instance_id"].as_str() {
                            candidates.push(id.to_string());
                        }
                    }
                }
            } else {
                for (candidate_id, candidate) in entries {
                    if candidate.name != *name {
                        continue;
                    }
                    if crate::xpkg::instance_scope(candidate_id).map(str::to_string) != private {
                        continue;
                    }
                    if let Some(selector) = &dependency.build {
                        if !selector
                            .matches_json_config(&candidate.build_id, &candidate.build_config)
                        {
                            continue;
                        }
                    }
                    candidates.push(candidate_id.clone());
                }
            }
            if candidates.len() != 1 {
                return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!(
                    "{}: 无法确定依赖 {} 的实例（匹配 {} 个）",
                    instance_id,
                    name,
                    candidates.len()
                ));
            }
            let target = &candidates[0];
            if dependency.provider == "system" {
                // system provider 的实例是环境绑定，不属于介质包集合；
                // 绑定本身已由 probe_system_binding 验证。
                resolved.insert(name.clone(), target.clone());
                entry_ranges.insert(name.clone(), dependency.range.clone());
                continue;
            }
            let target_entry = entries.get(target).ok_or_else(|| {
                XpkgError::new_categorized("E_PREFLIGHT_FAILED", "preflight", format!(
                    "{}: 依赖 {} 指向未知实例 {}",
                    instance_id, name, target
                ))
            })?;
            if !dependency.range.trim().is_empty()
                && !xpkg::version_satisfies(&target_entry.version, &dependency.range)
            {
                return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!(
                    "lock 依赖约束不满足: {} 需要 {} {}，介质提供 {}",
                    instance_id, name, dependency.range, target_entry.version
                ));
            }
            if dependency.provider != "system" {
                match (
                    position.get(instance_id.as_str()),
                    position.get(target.as_str()),
                ) {
                    (Some(dependent), Some(dependency_position))
                        if dependency_position > dependent =>
                    {
                        return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!(
                            "lock 安装顺序不满足依赖: {} 必须先于 {}",
                            target, instance_id
                        ));
                    }
                    (_, None) => {
                        return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!("lock 安装顺序缺少依赖实例: {}", target));
                    }
                    _ => {}
                }
            }
            if let Some(installed) = state.packages.get(target) {
                // 介质中的同一实例将在本计划中升级/重装：按介质目标版本校验，
                // 不因旧安装版本过时误拒（IOD-008）。
                let planned_update = installed.version != target_entry.version;
                if !planned_update
                    && !dependency.range.trim().is_empty()
                    && !xpkg::version_satisfies(&installed.version, &dependency.range)
                {
                    return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", format!(
                        "lock 依赖约束不满足: 已安装 {} {} 不满足 {} 对 {} 的要求 {}",
                        target, installed.version, instance_id, name, dependency.range
                    ));
                }
            }
            resolved.insert(name.clone(), target.clone());
            entry_ranges.insert(name.clone(), dependency.range.clone());
        }
        dependencies.insert(instance_id.clone(), resolved);
        ranges.insert(instance_id.clone(), entry_ranges);
    }
    Ok((dependencies, ranges))
}

/// 已安装状态需要的依赖实例映射与版本范围。
pub fn state_dependencies(media_root: &Path, state: &State) -> Result<DependencyMaps> {
    let index = crate::resolve::load_index(media_root)?;
    let lock: Value = crate::action::read_json(&media_root.join("xp_lock.json"))?;
    let selected = crate::resolve::selected_entries_with_ids(&index, &lock)?;
    let order: Vec<String> = serde_json::from_value(lock["install_order"].clone())
        .map_err(|e| XpkgError::io_categorized("E_PREFLIGHT_FAILED", "preflight", &e, format!("lock install_order 非法: {}", e)))?;
    let entries: BTreeMap<String, IndexEntry> = selected.into_iter().collect();
    let bindings: Vec<Value> = match lock.get("environment_bindings") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(_) => return crate::xpkg::err_categorized("E_PREFLIGHT_FAILED", "preflight", "lock environment_bindings 必须是数组（零兼容）".to_string()),
    };
    resolve_dependencies(&order, &entries, &bindings, state)
}

/// 每个实例的 build_config（写回 installed-state，供 graph/show 使用）。
pub fn build_configs(media_root: &Path) -> Result<BTreeMap<String, Value>> {
    let index = crate::resolve::load_index(media_root)?;
    let lock: Value = crate::action::read_json(&media_root.join("xp_lock.json"))?;
    let selected = crate::resolve::selected_entries_with_ids(&index, &lock)?;
    Ok(selected
        .into_iter()
        .map(|(id, entry)| (id, entry.build_config))
        .collect())
}
