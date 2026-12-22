use crate::index::{definition_sha256, instance_id, IndexEntry};
use crate::xpkg::{
    dependency_scope, parse_version, version_satisfies, BuildSelector, Dependency, Result,
    XpkgError, SPEC_VERSION,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub fn index_file(media_dir: &Path) -> Result<PathBuf> {
    let pointer = media_dir.join("successful-index.json");
    if !pointer.is_file() {
        return Ok(media_dir.join("xp_index.json"));
    }
    let value = crate::action::pointer(&pointer)?;
    let recorded = PathBuf::from(value["output"]["index"].as_str().unwrap_or(""));
    let archived = recorded
        .file_name()
        .map(|name| media_dir.join(name))
        .unwrap_or_else(|| media_dir.join("xp_index.json"));
    let path = if archived.is_file() {
        archived
    } else {
        recorded
    };
    crate::action::pointer_with_hash(&pointer, &path)?;
    Ok(path)
}

pub fn load_index(media_dir: &Path) -> Result<Value> {
    let path = index_file(media_dir)?;
    if !path.is_file() {
        return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("介质缺少 xp_index.json: {}", media_dir.display()));
    }
    let mut index = crate::action::read_json(&path)?;
    index["__media_root"] = json!(media_dir.to_string_lossy());
    Ok(index)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Node {
    scope: Option<String>,
    provider: String,
    name: String,
    build_id: Option<String>,
}
impl Node {
    fn id(&self) -> String {
        instance_id(
            self.scope.as_deref(),
            &self.provider,
            &self.name,
            self.build_id.as_deref(),
        )
    }
    fn package(entry: &IndexEntry, scope: Option<String>) -> Self {
        Self {
            scope,
            provider: "package".into(),
            name: entry.name.clone(),
            build_id: Some(entry.build_id.clone()),
        }
    }
}
#[derive(Clone)]
struct Requirement {
    dependency: Dependency,
    source_id: String,
}
#[derive(Clone)]
enum Assignment {
    Package(Box<IndexEntry>),
    System(Value),
}

type Resolution = (Vec<(String, IndexEntry)>, Vec<Value>);

fn selector_id(selector: Option<&BuildSelector>, candidates: &[IndexEntry]) -> String {
    if let Some(id) = selector.and_then(|s| s.build_id.clone()) {
        return id;
    }
    let build_type = selector
        .and_then(|s| s.build_type.as_deref())
        .unwrap_or("release");
    let linkage = selector
        .and_then(|s| s.linkage.as_deref())
        .unwrap_or_else(|| {
            if candidates
                .first()
                .is_some_and(|entry| entry.pkg_type == "static_library")
            {
                "static"
            } else {
                "shared"
            }
        });
    let libc = candidates
        .iter()
        .find_map(|entry| entry.target.as_ref().map(|target| target.libc.as_str()))
        .unwrap_or("glibc");
    format!("{}-{}-{}", build_type, linkage, libc)
}
fn candidate_matches(entry: &IndexEntry, requirements: &[Requirement]) -> bool {
    requirements.iter().all(|req| {
        let dep = &req.dependency;
        if !version_satisfies(&entry.version, &dep.range) {
            return false;
        }
        let Some(selector) = &dep.build else {
            let default_id = if matches!(entry.pkg_type.as_str(), "resource" | "meta") {
                "default".to_string()
            } else {
                default_native_id(entry)
            };
            return entry.build_id == default_id;
        };
        if entry.build_id != selector_id(Some(selector), std::slice::from_ref(entry)) {
            return false;
        }
        selector.matches_json_config(&entry.build_id, &entry.build_config)
    })
}
fn child_node(
    parent: &Node,
    parent_entry: &IndexEntry,
    name: &str,
    dep: &Dependency,
    packages: &BTreeMap<String, Vec<IndexEntry>>,
) -> Result<Node> {
    let declared = dependency_scope(
        &crate::xpkg::Xpkg {
            dependency_scopes: parent_entry.dependency_scopes.clone(),
            ..Default::default()
        },
        name,
        dep,
    );
    let scope = match parent.scope.as_deref() {
        None if declared.as_deref() == Some("private") => Some(parent.name.clone()),
        None => None,
        Some(_) if declared.as_deref() == Some("private") => {
            return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!(
                "{}: 私有闭包中禁止嵌套 private: {}",
                parent.id(),
                name
            ))
        }
        Some(_) if declared.as_deref() == Some("shared") => None,
        Some(scope) => Some(scope.to_string()),
    };
    if dep.provider == "system" {
        return Ok(Node {
            scope,
            provider: "system".into(),
            name: name.into(),
            build_id: None,
        });
    }
    let candidates = packages
        .get(name)
        .ok_or_else(|| XpkgError::new_categorized("E_RESOLVE_FAILED", "resolve", format!("{}: 依赖 {} 不在介质内", parent_entry.name, name)))?;
    let wanted = if dep.build.is_some() {
        selector_id(dep.build.as_ref(), candidates)
    } else {
        default_candidate(candidates)?.build_id.clone()
    };
    let build_id = if candidates.iter().any(|entry| entry.build_id == wanted) {
        wanted
    } else if candidates
        .iter()
        .any(|entry| matches!(entry.pkg_type.as_str(), "resource" | "meta"))
    {
        "default".into()
    } else {
        wanted
    };
    Ok(Node {
        scope,
        provider: "package".into(),
        name: name.into(),
        build_id: Some(build_id),
    })
}
fn default_native_id(entry: &IndexEntry) -> String {
    let linkage = if entry.pkg_type == "static_library" {
        "static"
    } else {
        "shared"
    };
    let libc = entry
        .target
        .as_ref()
        .map(|target| target.libc.as_str())
        .unwrap_or("glibc");
    format!("release-{}-{}", linkage, libc)
}

fn default_candidate(candidates: &[IndexEntry]) -> Result<&IndexEntry> {
    candidates
        .iter()
        .find(|entry| {
            let id = if matches!(entry.pkg_type.as_str(), "resource" | "meta") {
                "default".to_string()
            } else {
                default_native_id(entry)
            };
            entry.build_id == id
        })
        .ok_or_else(|| {
            XpkgError::new_categorized("E_RESOLVE_FAILED", "resolve", format!(
                "{} 没有默认构建变体",
                candidates
                    .first()
                    .map(|entry| entry.name.as_str())
                    .unwrap_or("?")
            ))
        })
}

fn environment_for(reqs: &[Requirement], catalogs: &Value, key: &Node) -> Result<Value> {
    let req = reqs
        .first()
        .ok_or_else(|| XpkgError::new_categorized("E_RESOLVE_FAILED", "resolve", format!("{}: 系统绑定缺少约束", key.id())))?;
    let local = req.dependency.environment.as_deref().unwrap_or("");
    let qualified = if local.contains(':') {
        local.to_string()
    } else {
        format!("{}:{}", req.source_id, local)
    };
    for other in reqs.iter().skip(1) {
        let other_name = other.dependency.environment.as_deref().unwrap_or("");
        let other_qualified = if other_name.contains(':') {
            other_name.to_string()
        } else {
            format!("{}:{}", other.source_id, other_name)
        };
        if other_qualified != qualified {
            return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("{}: 同一实例绑定了不同环境", key.id()));
        }
    }
    let definition = catalogs["environments"]
        .get(&qualified)
        .cloned()
        .ok_or_else(|| XpkgError::new_categorized("E_RESOLVE_FAILED", "resolve", format!("{}: 系统环境不存在 {}", key.id(), qualified)))?;
    let mut ranges: Vec<String> = reqs
        .iter()
        .map(|req| req.dependency.range.clone())
        .collect();
    ranges.sort();
    ranges.dedup();
    let version_kind = definition["version_kind"].as_str().unwrap_or("");
    let expected_version = match crate::range::expected_binding_version(version_kind, &ranges) {
        Ok(value) => value,
        Err(crate::range::BindingExpectedError::NamedMismatch) => {
            return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("{}: named 系统环境的名称约束不一致", key.id()));
        }
        Err(crate::range::BindingExpectedError::Normalize(error)) => {
            return Err(crate::xpkg::coded_err(
                "E_BINDING_INVALID",
                "dependency",
                Some(&crate::xpkg::binding_pointer(&key.id(), "expected_version")),
                format!("{}: 环境 {} 的 range 非法: {}", key.id(), qualified, error),
            ));
        }
        Err(crate::range::BindingExpectedError::Intersect(error)) => {
            return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("{}: {}", key.id(), error));
        }
        Err(crate::range::BindingExpectedError::Unsatisfiable(normalized)) => {
            return Err(crate::xpkg::coded_err(
                "E_BINDING_INVALID",
                "dependency",
                Some(&crate::xpkg::binding_pointer(&key.id(), "expected_version")),
                format!(
                    "{}: 共享环境 {} 的 range 交集为空，拒绝提交冲突 Binding；ranges={:?}",
                    key.id(),
                    qualified,
                    normalized
                ),
            ));
        }
    };
    let root = definition["root"].as_str().unwrap_or("").to_string();
    let build_root = definition["build_root"]
        .as_str()
        .unwrap_or(&root)
        .to_string();
    let target_root = definition["target_root"]
        .as_str()
        .unwrap_or(&root)
        .to_string();
    Ok(json!({
        "instance_id": key.id(), "name": key.name, "provider": "system", "scope": key.scope,
        "source_id": qualified.split(':').next().unwrap(), "environment": qualified,
        "root": root, "build_root": build_root, "target_root": target_root,
        "expected_version": expected_version, "definition_sha256": definition_sha256(&definition)?, "definition": definition,
    }))
}

fn load_catalogs(index: &Value) -> Result<Value> {
    if index.get("environments").is_some() {
        return Ok(json!({"environments": index["environments"]}));
    }
    let path = Path::new(index["__media_root"].as_str().unwrap_or(".")).join("environments.json");
    if path.is_file() {
        return crate::action::read_json(&path);
    }
    Ok(json!({"environments": {}}))
}

fn resolve_inner(index: &Value, targets: &[String]) -> Result<Resolution> {
    let entries: Vec<IndexEntry> =
        serde_json::from_value(index["packages"].clone()).map_err(|e| XpkgError::from_io_error("E_RESOLVE_FAILED", "resolve", &e))?;
    let catalogs = load_catalogs(index)?;
    let mut pool: BTreeMap<String, Vec<IndexEntry>> = BTreeMap::new();
    for entry in entries {
        pool.entry(entry.name.clone()).or_default().push(entry);
    }
    for candidates in pool.values_mut() {
        candidates.sort_by(|a, b| {
            parse_version(&b.version)
                .unwrap_or_default()
                .cmp(&parse_version(&a.version).unwrap_or_default())
                .then(a.build_id.cmp(&b.build_id))
        });
    }
    let dep_names: BTreeSet<&str> = pool
        .values()
        .flatten()
        .flat_map(|e| {
            e.dependencies
                .iter()
                .filter(|(_, d)| d.provider == "package")
                .map(|(name, _)| name.as_str())
        })
        .collect();
    let mut required: BTreeMap<Node, Vec<Requirement>> = BTreeMap::new();
    if targets.is_empty() {
        for (name, candidates) in &pool {
            if dep_names.contains(name.as_str()) {
                continue;
            }
            let candidate = default_candidate(candidates)?;
            required
                .entry(Node::package(candidate, None))
                .or_default()
                .push(Requirement {
                    dependency: Dependency::package(String::new()),
                    source_id: candidate.source_id.clone(),
                });
        }
    } else {
        for target in targets {
            if target.contains(':') {
                let instance = crate::identity::InstanceId::parse(target)?;
                required
                    .entry(Node {
                        scope: instance.scope().map(str::to_string),
                        provider: instance.provider().to_string(),
                        name: instance.name().to_string(),
                        build_id: instance.build_id().map(str::to_string),
                    })
                    .or_default();
            } else {
                let candidates = pool
                    .get(target)
                    .ok_or_else(|| XpkgError::new_categorized("E_RESOLVE_FAILED", "resolve", format!("--target 不存在于介质: {}", target)))?;
                let candidate = default_candidate(candidates)?;
                required
                    .entry(Node::package(candidate, None))
                    .or_default()
                    .push(Requirement {
                        dependency: Dependency::package(String::new()),
                        source_id: candidate.source_id.clone(),
                    });
            }
        }
    }
    let mut assignment: BTreeMap<Node, Assignment> = BTreeMap::new();
    let mut diagnostics: Vec<String> = Vec::new();
    fn describe_requirement(requirement: &Requirement, node: &Node) -> String {
        let dependency = &requirement.dependency;
        let selector = dependency
            .build
            .as_ref()
            .map(|build| format!("{:?}", build))
            .unwrap_or_else(|| "default".to_string());
        format!(
            "source={} target={} range={:?} provider={} scope={} environment={:?} build={}",
            requirement.source_id,
            node.id(),
            dependency.range,
            dependency.provider,
            dependency.scope.as_deref().unwrap_or("-"),
            dependency.environment,
            selector
        )
    }
    fn push_diagnostic(diagnostics: &mut Vec<String>, message: String) {
        if !diagnostics.contains(&message) && diagnostics.len() < 32 {
            diagnostics.push(message);
        }
    }
    fn backtrack(
        required: &mut BTreeMap<Node, Vec<Requirement>>,
        assignment: &mut BTreeMap<Node, Assignment>,
        pool: &BTreeMap<String, Vec<IndexEntry>>,
        catalogs: &Value,
        diagnostics: &mut Vec<String>,
    ) -> Result<bool> {
        for (node, requirements) in required.iter() {
            match assignment.get(node) {
                Some(Assignment::Package(entry)) if !candidate_matches(entry, requirements) => {
                    let constraints: Vec<String> = requirements
                        .iter()
                        .map(|requirement| describe_requirement(requirement, node))
                        .collect();
                    push_diagnostic(
                        diagnostics,
                        format!(
                            "候选冲突: 包 {} 已选择 {}@{} ({}) 但不满足约束 [{}]",
                            node.name,
                            entry.name,
                            entry.version,
                            entry.source_id,
                            constraints.join("; ")
                        ),
                    );
                    return Ok(false);
                }
                Some(Assignment::System(existing)) => {
                    let expected = match environment_for(requirements, catalogs, node) {
                        Ok(expected) => expected,
                        Err(error) => {
                            push_diagnostic(
                                diagnostics,
                                format!(
                                    "环境绑定冲突: {} 无法派生环境绑定: {}",
                                    node.id(),
                                    error.message
                                ),
                            );
                            return Err(error);
                        }
                    };
                    if existing["environment"] != expected["environment"]
                        || existing["expected_version"] != expected["expected_version"]
                        || existing["definition_sha256"] != expected["definition_sha256"]
                    {
                        push_diagnostic(
                            diagnostics,
                            format!(
                                "环境绑定冲突: {} 的既有绑定 environment={} expected_version={} 与当前约束不一致",
                                node.id(),
                                existing["environment"],
                                existing["expected_version"]
                            ),
                        );
                        return Ok(false);
                    }
                }
                _ => {}
            }
        }
        let pending: Vec<Node> = required
            .keys()
            .filter(|node| !assignment.contains_key(*node))
            .cloned()
            .collect();
        if pending.is_empty() {
            return Ok(true);
        }
        let node = pending
            .into_iter()
            .min_by_key(|node| {
                if node.provider == "system" {
                    0
                } else {
                    pool.get(&node.name)
                        .map(|c| {
                            c.iter()
                                .filter(|e| candidate_matches(e, &required[node]))
                                .count()
                        })
                        .unwrap_or(0)
                }
            })
            .unwrap();
        if node.provider == "system" {
            let reqs = required[&node].clone();
            let binding = environment_for(&reqs, catalogs, &node)?;
            if reqs.iter().any(|req| {
                req.dependency.environment.as_deref().map(|e| {
                    if e.contains(':') {
                        e.to_string()
                    } else {
                        format!("{}:{}", req.source_id, e)
                    }
                }) != Some(binding["environment"].as_str().unwrap().into())
            }) {
                return Ok(false);
            }
            assignment.insert(node.clone(), Assignment::System(binding));
            let resolved = backtrack(required, assignment, pool, catalogs, diagnostics)?;
            if !resolved {
                assignment.remove(&node);
            }
            return Ok(resolved);
        }
        let all_entries = pool.get(&node.name).cloned().unwrap_or_default();
        let candidates: Vec<_> = all_entries
            .iter()
            .filter(|entry| {
                candidate_matches(entry, &required[&node])
                    && entry.build_id == node.build_id.clone().unwrap_or_default()
            })
            .cloned()
            .collect();
        if candidates.is_empty() {
            let constraints: Vec<String> = required[&node]
                .iter()
                .map(|requirement| describe_requirement(requirement, &node))
                .collect();
            let available: Vec<String> = all_entries
                .iter()
                .map(|entry| {
                    format!(
                        "{}@{} build={} ({})",
                        entry.name, entry.version, entry.build_id, entry.source_id
                    )
                })
                .collect();
            push_diagnostic(
                diagnostics,
                format!(
                    "候选缺失: 包 {} (实例 {}) 无满足约束的候选；约束 [{}]；介质可用候选 [{}]",
                    node.name,
                    node.id(),
                    if constraints.is_empty() {
                        "（无显式范围约束）".to_string()
                    } else {
                        constraints.join("; ")
                    },
                    if available.is_empty() {
                        "无".to_string()
                    } else {
                        available.join(", ")
                    }
                ),
            );
        }
        for candidate in candidates {
            assignment.insert(
                node.clone(),
                Assignment::Package(Box::new(candidate.clone())),
            );
            let mut added = Vec::new();
            let mut valid = true;
            for (name, dependency) in &candidate.dependencies {
                let child = child_node(&node, &candidate, name, dependency, pool)?;
                if child.provider == "package" && !pool.contains_key(name) {
                    push_diagnostic(
                        diagnostics,
                        format!(
                            "依赖缺失: {}@{} (source={}) 依赖包 {} range={:?} environment={:?}，但介质中无该包候选",
                            candidate.name,
                            candidate.version,
                            candidate.source_id,
                            name,
                            dependency.range,
                            dependency.environment
                        ),
                    );
                    valid = false;
                    break;
                }
                required
                    .entry(child.clone())
                    .or_default()
                    .push(Requirement {
                        dependency: dependency.clone(),
                        source_id: candidate.source_id.clone(),
                    });
                added.push(child);
            }
            if valid && backtrack(required, assignment, pool, catalogs, diagnostics)? {
                return Ok(true);
            }
            for child in added {
                if let Some(reqs) = required.get_mut(&child) {
                    reqs.pop();
                    if reqs.is_empty() && !assignment.contains_key(&child) {
                        required.remove(&child);
                    }
                }
            }
            assignment.remove(&node);
        }
        Ok(false)
    }
    if !backtrack(&mut required, &mut assignment, &pool, &catalogs, &mut diagnostics)? {
        let detail = if diagnostics.is_empty() {
            "无满足全部实例约束的版本、provider 或构建变体组合".to_string()
        } else {
            diagnostics.into_iter().take(8).collect::<Vec<_>>().join("\n")
        };
        let summary = detail.lines().next().unwrap_or("").to_string();
        let mut error = crate::xpkg::coded_err(
            "E_RESOLVE_FAILED",
            "resolve",
            None,
            format!("依赖解析失败: {}", summary),
        );
        error.detail = Some(detail);
        return Err(error);
    }
    let mut packages = Vec::new();
    let mut bindings = Vec::new();
    for (node, assigned) in assignment {
        match assigned {
            Assignment::Package(entry) => packages.push((node.id(), *entry)),
            Assignment::System(binding) => bindings.push(binding),
        }
    }
    Ok((packages, bindings))
}

pub fn selected_entries_with_ids(index: &Value, lock: &Value) -> Result<Vec<(String, IndexEntry)>> {
    if !crate::xpkg::spec_supported(index["spec"].as_str().unwrap_or(""))
        || !crate::xpkg::spec_supported(lock["spec"].as_str().unwrap_or(""))
    {
        return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", "index/lock spec 版本不符".to_string());
    }
    let candidates: Vec<IndexEntry> =
        serde_json::from_value(index["packages"].clone()).map_err(|e| XpkgError::from_io_error("E_RESOLVE_FAILED", "resolve", &e))?;
    let resolved = lock["resolved"]
        .as_array()
        .ok_or_else(|| XpkgError::new_categorized("E_RESOLVE_FAILED", "resolve", "lock 缺少 resolved 数组".to_string()))?;
    let order: Vec<String> = serde_json::from_value(lock["install_order"].clone())
        .map_err(|e| XpkgError::io_categorized("E_RESOLVE_FAILED", "resolve", &e, format!("lock install_order 非法: {}", e)))?;
    let resolved_ids: BTreeSet<String> = resolved
        .iter()
        .filter_map(|entry| entry["instance_id"].as_str().map(str::to_string))
        .collect();
    if resolved_ids.len() != resolved.len() || resolved_ids != order.iter().cloned().collect() {
        return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", "lock 的 install_order 与 resolved.instance_id 集合不一致".to_string());
    }
    let mut selected = BTreeMap::new();
    for item in resolved {
        let id = item["instance_id"].as_str().unwrap_or("");
        let matches: Vec<_> = candidates
            .iter()
            .filter(|entry| {
                entry.name == item["name"]
                    && entry.version == item["version"]
                    && entry.arch == item["arch"]
                    && entry.build_id == item["build_id"]
                    && entry.source_id == item["source_id"]
                    && entry.file == item["file"]
                    && entry.sha256 == item["sha256"]
                    && entry.build_environment_sha256.as_deref()
                        == item.get("build_environment_sha256").and_then(Value::as_str)
            })
            .collect();
        if matches.len() != 1 {
            return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("lock 条目无法唯一匹配 index: {}", id));
        }
        let scope = item["scope"].as_str();
        if id != matches[0].instance_id(scope) {
            return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("lock instance_id 与 scope/build_id 不一致: {}", id));
        }
        selected.insert(id.to_string(), matches[0].clone());
    }
    let entries: Vec<_> = order
        .iter()
        .map(|id| (id.clone(), selected[id].clone()))
        .collect();
    for (id, entry) in &entries {
        match &entry.build_environment_sha256 {
            Some(value)
                if !(value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))) =>
            {
                return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!(
                    "lock/index 条目 {} 的 build_environment_sha256 必须为 64-hex 小写",
                    id
                ));
            }
            None if entry.pkg_type == "ros" => {
                return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!(
                    "ROS 条目 {} 缺少 build_environment_sha256（C-DEC-04）",
                    id
                ));
            }
            _ => {}
        }
    }
    let positions: BTreeMap<&str, usize> = order
        .iter()
        .enumerate()
        .map(|(i, id)| (id.as_str(), i))
        .collect();
    let mut system_requirements: BTreeMap<Node, Vec<Requirement>> = BTreeMap::new();
    for (id, entry) in &entries {
        let parent_scope = id
            .split('/')
            .next()
            .filter(|_| id.contains('/'))
            .map(str::to_string);
        let parent = Node {
            scope: parent_scope,
            provider: "package".into(),
            name: entry.name.clone(),
            build_id: Some(entry.build_id.clone()),
        };
        let pool: BTreeMap<String, Vec<IndexEntry>> =
            candidates.iter().fold(BTreeMap::new(), |mut map, entry| {
                map.entry(entry.name.clone())
                    .or_default()
                    .push(entry.clone());
                map
            });
        for (name, dependency) in &entry.dependencies {
            let child = child_node(&parent, entry, name, dependency, &pool)?;
            if child.provider == "system" {
                system_requirements
                    .entry(child)
                    .or_default()
                    .push(Requirement {
                        dependency: dependency.clone(),
                        source_id: entry.source_id.clone(),
                    });
                continue;
            }
            let child_id = child.id();
            if !selected.contains_key(&child_id)
                || positions[child_id.as_str()] >= positions[id.as_str()]
            {
                return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("lock 拓扑序非法: {} 应先于 {}", child_id, id));
            }
            let child_entry = &selected[&child_id];
            if !version_satisfies(&child_entry.version, &dependency.range) {
                return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!(
                    "lock 依赖约束不满足: {} 要求 {} {},实际 {}",
                    id, child_id, dependency.range, child_entry.version
                ));
            }
            if dependency.build.as_ref().is_some_and(|selector| {
                !selector.matches_json_config(&child_entry.build_id, &child_entry.build_config)
            }) {
                return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("lock 构建变体约束不满足: {} -> {}", id, child_id));
            }
        }
    }
    let catalogs = load_catalogs(index)?;
    let bindings = lock["environment_bindings"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for (node, requirements) in system_requirements {
        let expected = environment_for(&requirements, &catalogs, &node)?;
        let existing = bindings
            .iter()
            .find(|binding| binding["instance_id"].as_str() == Some(node.id().as_str()))
            .ok_or_else(|| XpkgError::new_categorized("E_RESOLVE_FAILED", "resolve", format!("lock 缺少系统绑定: {}", node.id())))?;
        for field in [
            "environment",
            "root",
            "build_root",
            "target_root",
            "expected_version",
            "definition_sha256",
        ] {
            if existing[field] != expected[field] {
                return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!(
                    "lock 系统绑定 {} 与介质不一致: {}",
                    node.id(),
                    field
                ));
            }
        }
    }
    Ok(entries)
}
pub fn build_lock_for(index: &Value, targets: &[String]) -> Result<Value> {
    let (entries, bindings) = if targets.iter().any(|target| target.contains('/')) {
        let (all_entries, all_bindings) = resolve_inner(index, &[])?;
        let all: BTreeMap<String, IndexEntry> = all_entries.iter().cloned().collect();
        let pool: BTreeMap<String, Vec<IndexEntry>> =
            all.values().fold(BTreeMap::new(), |mut map, entry| {
                map.entry(entry.name.clone())
                    .or_default()
                    .push(entry.clone());
                map
            });
        fn collect(
            id: &str,
            all: &BTreeMap<String, IndexEntry>,
            pool: &BTreeMap<String, Vec<IndexEntry>>,
            entries: &mut BTreeMap<String, IndexEntry>,
            systems: &mut BTreeSet<String>,
        ) -> Result<()> {
            if entries.contains_key(id) {
                return Ok(());
            }
            let entry = all
                .get(id)
                .ok_or_else(|| XpkgError::new_categorized("E_RESOLVE_FAILED", "resolve", format!("--target 不在完整实例图中: {}", id)))?
                .clone();
            entries.insert(id.into(), entry.clone());
            let scope = id
                .split('/')
                .next()
                .filter(|_| id.contains('/'))
                .map(str::to_string);
            let parent = Node {
                scope,
                provider: "package".into(),
                name: entry.name.clone(),
                build_id: Some(entry.build_id.clone()),
            };
            for (name, dependency) in &entry.dependencies {
                let child = child_node(&parent, &entry, name, dependency, pool)?;
                if child.provider == "system" {
                    systems.insert(child.id());
                } else {
                    collect(&child.id(), all, pool, entries, systems)?;
                }
            }
            Ok(())
        }
        let mut selected_entries = BTreeMap::new();
        let mut systems = BTreeSet::new();
        for target in targets {
            collect(target, &all, &pool, &mut selected_entries, &mut systems)?;
        }
        let bindings = all_bindings
            .into_iter()
            .filter(|binding| systems.contains(binding["instance_id"].as_str().unwrap_or("")))
            .collect();
        (selected_entries.into_iter().collect(), bindings)
    } else {
        resolve_inner(index, targets)?
    };
    let selected: BTreeMap<String, IndexEntry> = entries.iter().cloned().collect();
    let mut state = BTreeMap::new();
    fn visit(
        id: &str,
        selected: &BTreeMap<String, IndexEntry>,
        state: &mut BTreeMap<String, u8>,
        order: &mut Vec<String>,
    ) -> Result<()> {
        match state.get(id).copied().unwrap_or(0) {
            2 => return Ok(()),
            1 => return crate::xpkg::err_categorized("E_RESOLVE_FAILED", "resolve", format!("实例依赖环: {}", id)),
            _ => {}
        }
        state.insert(id.into(), 1);
        let entry = &selected[id];
        let scope = id
            .split('/')
            .next()
            .filter(|_| id.contains('/'))
            .map(str::to_string);
        let parent = Node {
            scope,
            provider: "package".into(),
            name: entry.name.clone(),
            build_id: Some(entry.build_id.clone()),
        };
        let pool: BTreeMap<String, Vec<IndexEntry>> =
            selected.values().fold(BTreeMap::new(), |mut map, entry| {
                map.entry(entry.name.clone())
                    .or_default()
                    .push(entry.clone());
                map
            });
        for (name, dependency) in &entry.dependencies {
            let child = child_node(&parent, entry, name, dependency, &pool)?;
            if child.provider == "package" && selected.contains_key(&child.id()) {
                visit(&child.id(), selected, state, order)?;
            }
        }
        state.insert(id.into(), 2);
        order.push(id.into());
        Ok(())
    }
    let mut order = Vec::new();
    for id in selected.keys() {
        visit(id, &selected, &mut state, &mut order)?;
    }
    let resolved: Vec<Value> = entries.iter().map(|(id, entry)| json!({
        "instance_id": id, "name": entry.name, "scope": id.split('/').next().filter(|_| id.contains('/')),
        "source_id": entry.source_id, "version": entry.version, "build_id": entry.build_id,
        "build_config_hash": entry.build_config_hash,
        "build_environment_sha256": entry.build_environment_sha256,
        "arch": entry.arch, "file": entry.file, "sha256": entry.sha256,
    })).collect();
    let mut lock = json!({"spec": SPEC_VERSION, "type": "lock", "resolved": resolved, "environment_bindings": bindings, "install_order": order});
    if targets.is_empty() {
        if let Some(release) = index.get("release") {
            lock["release"] = release.clone();
        }
    }
    Ok(lock)
}
pub fn run_resolve(
    media_dir: &Path,
    out_file: Option<&Path>,
    targets: &[String],
    index_pointer: Option<&Path>,
    command: Option<serde_json::Value>,
) -> Result<std::path::PathBuf> {
    let (source_dir, index_operation) = if let Some(pointer) = index_pointer {
        let value = crate::action::pointer_with_recovery(pointer)?;
        let index = PathBuf::from(value["output"]["index"].as_str().unwrap_or(""));
        crate::action::pointer_with_hash(pointer, &index)?;
        (
            index.parent().unwrap_or(media_dir).to_path_buf(),
            pointer.to_path_buf(),
        )
    } else {
        (
            media_dir.to_path_buf(),
            media_dir.join("successful-index.json"),
        )
    };
    let index_pointer = index_operation;
    if index_pointer.is_file() {
        let value = crate::action::pointer_with_recovery(&index_pointer)?;
        let index = PathBuf::from(value["output"]["index"].as_str().unwrap_or(""));
        crate::action::pointer_with_hash(&index_pointer, &index)?;
    }
    let parent = if index_pointer.is_file() {
        crate::action::pointer_with_recovery(&index_pointer)?["operate_id"]
            .as_str()
            .map(str::to_string)
    } else {
        None
    };
    let mut action = crate::action::Action::new(
        media_dir,
        "resolve",
        json!({"targets": targets, "parent_operate_id": parent, "command": command}),
        Some(media_dir.join("action.lock")),
    )?;
    match run_resolve_inner(&source_dir, media_dir, out_file, targets, &index_pointer) {
        Ok((out, mut publication)) => {
            let output = json!({"lock": out, "sha256": crate::xpkg::sha256_file(&out)?});
            let pointer = out.parent().unwrap().join("successful-resolve.json");
            publication.protect(&[
                action.record_path().to_path_buf(),
                action.result_path(),
                pointer.clone(),
            ])?;
            action.succeed_and_publish(output, &pointer)?;
            publication.commit()?;
            action.complete();
            Ok(out)
        }
        Err(error) => {
            action.fail(&error);
            Err(error)
        }
    }
}

fn run_resolve_inner(
    source_dir: &Path,
    media_dir: &Path,
    out_file: Option<&Path>,
    targets: &[String],
    index_pointer: &Path,
) -> Result<(std::path::PathBuf, crate::action::Publication)> {
    let mut index = load_index(source_dir)?;
    index["__media_root"] = json!(media_root_string(source_dir));
    let mut lock = build_lock_for(&index, targets)?;
    if index_pointer.is_file() {
        lock["index_operation"] = crate::action::pointer_with_recovery(index_pointer)?;
    }
    let out = out_file
        .map(Path::to_path_buf)
        .unwrap_or_else(|| media_dir.join("xp_lock.json"));
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_RESOLVE_FAILED", "resolve", &e))?;
    }
    let temp = out.with_extension(format!("json.tmp-{}", crate::action::operation_id()?));
    std::fs::write(&temp, serde_json::to_string_pretty(&lock).unwrap())
        .map_err(|e| XpkgError::from_io_error("E_RESOLVE_FAILED", "resolve", &e))?;
    let publication = crate::action::publish_guard(media_dir, &[(temp, out.clone())])?;
    crate::info!(
        "  已生成: {} ({} 个包实例, {} 个系统绑定)",
        out.display(),
        lock["resolved"].as_array().unwrap().len(),
        lock["environment_bindings"].as_array().unwrap().len()
    );
    Ok((out, publication))
}
fn media_root_string(path: &Path) -> String {
    path.to_string_lossy().to_string()
}
