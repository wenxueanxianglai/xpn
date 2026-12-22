use crate::xpkg::{Result, XpkgError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ResolvedDependency {
    pub name: String,
    pub range: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum PackageStatus {
    Installed,
    Reinstalling,
    Removing,
    Broken,
}

impl PackageStatus {
    pub const ALL: [PackageStatus; 4] = [
        PackageStatus::Installed,
        PackageStatus::Reinstalling,
        PackageStatus::Removing,
        PackageStatus::Broken,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            PackageStatus::Installed => "installed",
            PackageStatus::Reinstalling => "reinstalling",
            PackageStatus::Removing => "removing",
            PackageStatus::Broken => "broken",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PkgInfo {
    pub name: String,
    #[serde(default = "package_provider")]
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_id: Option<String>,
    pub version: String,
    pub build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_config_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_config: Option<Value>,
    #[serde(rename = "as")]
    pub strategy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default)]
    pub dependencies: BTreeMap<String, ResolvedDependency>,
    #[serde(default)]
    pub prerequisites: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<PackageStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger_sha256: Option<String>,
}
fn package_provider() -> String {
    "package".into()
}

pub fn now_iso() -> Result<String> {
    crate::xpkg::now_utc_iso()
}

fn validate_digest(value: &Value, field: &str) -> Result<()> {
    let valid = value.as_str().is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    if valid {
        Ok(())
    } else {
        crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("{} 必须是 64 位小写 sha256", field))
    }
}

fn state_pointer(parts: &[&str]) -> String {
    let mut pointer = String::new();
    for part in parts {
        pointer.push('/');
        pointer.push_str(&part.replace('~', "~0").replace('/', "~1"));
    }
    pointer
}

fn state_field_missing(pointer: String, message: String) -> XpkgError {
    crate::xpkg::coded_err("E_STATE_FIELD_MISSING", "state", Some(&pointer), message)
}

fn state_field_invalid(pointer: String, message: String) -> XpkgError {
    crate::xpkg::coded_err("E_STATE_FIELD_INVALID", "state", Some(&pointer), message)
}

fn validate_required_fact_fields(
    id: &str,
    package: &serde_json::Map<String, Value>,
) -> Result<()> {
    for field in [
        "source_id",
        "build_config_hash",
        "sha256",
        "package_file",
        "installed_at",
        "status",
        "operation_id",
        "ledger_sha256",
    ] {
        let pointer = state_pointer(&["packages", id, field]);
        let Some(raw) = package.get(field) else {
            return Err(state_field_missing(
                pointer,
                format!("实例 {} 缺少必填字段 {}", id, field),
            ));
        };
        let Some(text) = raw.as_str().filter(|text| !text.is_empty()) else {
            return Err(state_field_invalid(
                pointer,
                format!("实例 {} 的字段 {} 必须为非空字符串", id, field),
            ));
        };
        match field {
            "build_config_hash" | "sha256" | "ledger_sha256" => {
                let valid = text.len() == 64
                    && text
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
                if !valid {
                    return Err(state_field_invalid(
                        pointer,
                        format!("实例 {} 的字段 {} 必须是 64 位小写 sha256", id, field),
                    ));
                }
            }
            "installed_at" => {
                if !crate::xpkg::is_utc_iso8601(text)
                    || text <= "1970-01-01T00:00:00Z"
                {
                    return Err(state_field_invalid(
                        pointer,
                        format!("实例 {} 的 installed_at 非法或未晚于 epoch: {}", id, text),
                    ));
                }
            }
            "status" => {
                if !PackageStatus::ALL.iter().any(|status| status.as_str() == text) {
                    return Err(state_field_invalid(
                        pointer,
                        format!("实例 {} 的 status 非法: {}", id, text),
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

impl State {
    pub fn from_document(mut value: Value) -> Result<Self> {
        if !crate::xpkg::spec_supported(value["spec"].as_str().unwrap_or("")) {
            return Err(crate::xpkg::coded_err(
                "E_VERSION_UNSUPPORTED",
                "invalid_document",
                Some("/spec"),
                "installed-state 的 spec/type 必须为 xpn/4 installed-state",
            ));
        }
        if value["type"] != "installed-state" {
            return Err(crate::xpkg::coded_err(
                "E_STATE_FIELD_INVALID",
                "state",
                Some("/type"),
                "installed-state 的 spec/type 必须为 xpn/4 installed-state",
            ));
        }
        let object = value
            .as_object()
            .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "installed-state 必须是对象".to_string()))?;
        let allowed = [
            "spec",
            "type",
            "release",
            "profile",
            "baseline",
            "strategy_history",
            "packages",
            "environment_bindings",
            "pending_operations",
            "root",
            "generation",
            "updated_at",
            "next_history_seq",
        ];
        if let Some(field) = object
            .keys()
            .find(|field| !allowed.contains(&field.as_str()))
        {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("installed-state 包含未知字段 {}", field));
        }
        for field in [
            "root",
            "generation",
            "baseline",
            "strategy_history",
            "packages",
            "environment_bindings",
            "updated_at",
            "next_history_seq",
            "pending_operations",
        ] {
            let pointer = state_pointer(&[field]);
            let Some(raw) = object.get(field) else {
                return Err(state_field_missing(
                    pointer,
                    format!("installed-state 缺少必填字段 {}", field),
                ));
            };
            if raw.is_null() {
                return Err(state_field_missing(
                    pointer,
                    format!("installed-state 必填字段 {} 不能为 null", field),
                ));
            }
            let type_ok = match field {
                "root" | "updated_at" => raw.is_string(),
                "generation" | "next_history_seq" => raw.as_u64().is_some(),
                "baseline" | "strategy_history" | "packages" | "environment_bindings" => {
                    raw.is_object()
                }
                "pending_operations" => raw.is_array(),
                _ => true,
            };
            if !type_ok {
                return Err(state_field_missing(
                    pointer,
                    format!("installed-state 必填字段 {} 类型不符合 xpn/4 Schema", field),
                ));
            }
        }
        if let Some(root) = object.get("root").and_then(Value::as_str) {
            if !root.starts_with('/') {
                return Err(state_field_invalid(
                    state_pointer(&["root"]),
                    "installed-state.root 必须是绝对路径".to_string(),
                ));
            }
        }
        if let Some(updated_at) = object.get("updated_at").and_then(Value::as_str) {
            if !crate::xpkg::is_utc_iso8601(updated_at) {
                return Err(state_field_invalid(
                    state_pointer(&["updated_at"]),
                    format!("installed-state.updated_at 非法: {}", updated_at),
                ));
            }
        }
        if let Some(next_history_seq) = object.get("next_history_seq").and_then(Value::as_u64) {
            if next_history_seq < 1 {
                return Err(state_field_invalid(
                    state_pointer(&["next_history_seq"]),
                    "installed-state.next_history_seq 必须 >= 1".to_string(),
                ));
            }
        }
        let pending = object
            .get("pending_operations")
            .and_then(Value::as_array)
            .ok_or_else(|| {
            state_field_missing(
                state_pointer(&["pending_operations"]),
                "installed-state.pending_operations 必须是字符串数组".to_string(),
            )
        })?;
        if pending.iter().any(|item| item.as_str().is_none()) {
            return Err(state_field_invalid(
                state_pointer(&["pending_operations"]),
                "installed-state.pending_operations 必须是字符串数组".to_string(),
            ));
        }
        let packages = value["packages"].as_object();
        for (id, package) in packages.into_iter().flatten() {
            let Some(package_object) = package.as_object() else {
                return Err(state_field_invalid(
                    state_pointer(&["packages", id]),
                    format!("实例 {} 必须是对象", id),
                ));
            };
            validate_required_fact_fields(id, package_object)?;
            for field in [
                "name",
                "provider",
                "version",
                "build_id",
                "as",
                "dependencies",
                "prerequisites",
                "install_fingerprint",
                "status",
            ] {
                if package.get(field).is_none() {
                    return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("实例 {} 缺少必填字段 {}", id, field));
                }
            }
        }
        for (id, binding) in value["environment_bindings"]
            .as_object()
            .into_iter()
            .flatten()
        {
            for field in [
                "environment",
                "provider",
                "root",
                "target_root",
                "expected_version",
                "definition_sha256",
                "definition",
            ] {
                if binding.get(field).is_none() {
                    return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("环境绑定 {} 缺少必填字段 {}", id, field));
                }
            }
        }
        let object = value.as_object_mut().unwrap();
        object.remove("spec");
        object.remove("type");
        let state: State = serde_json::from_value(value)
            .map_err(|error| XpkgError::io_categorized("E_STATE_FAILED", "state", &error, format!("installed-state 字段损坏: {}", error)))?;
        state.validate()?;
        Ok(state)
    }

    pub(crate) fn validate_dependency_references(&self) -> Result<()> {
        self.validate_dependency_references_filtered(|_, _| true, &BTreeSet::new())
    }

    /// 安装前校验稳定实例的依赖闭包。
    /// `installing` 是中断恢复的中间态；`pending` 中的实例会被本次计划替换或补齐。
    pub(crate) fn validate_settled_dependency_references(
        &self,
        pending: &BTreeSet<String>,
    ) -> Result<()> {
        self.validate_dependency_references_filtered(
            |id, _info| !pending.contains(id),
            pending,
        )
    }

    fn validate_dependency_references_filtered(
        &self,
        include: impl Fn(&str, &PkgInfo) -> bool,
        pending: &BTreeSet<String>,
    ) -> Result<()> {
        for (id, info) in &self.packages {
            if !include(id, info) {
                continue;
            }
            for dependency in info.dependencies.keys() {
                let missing = match crate::identity::InstanceId::parse(dependency)? {
                    crate::identity::InstanceId::Package { .. } => {
                        !self.packages.contains_key(dependency) && !pending.contains(dependency)
                    }
                    crate::identity::InstanceId::System { .. } => {
                        !self.environment_bindings.contains_key(dependency)
                            && !pending.contains(dependency)
                    }
                };
                if missing {
                    return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
                        "实例 {} 的依赖目标不存在或 provider/scope 不匹配: {}",
                        id, dependency
                    ));
                }
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        for (id, info) in &self.packages {
            let instance = crate::identity::InstanceId::parse(id)?;
            instance.validate_fields(
                &info.provider,
                &info.name,
                info.scope.as_deref(),
                Some(&info.build_id),
            )?;
            if !["tar", "deb"].contains(&info.strategy.as_str()) {
                return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("实例 {} 的安装策略非法", id));
            }
            for (target, dependency) in &info.dependencies {
                crate::identity::InstanceId::parse(target)?;
                if dependency.name.trim().is_empty() {
                    return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("实例 {} 的依赖 {} 缺少逻辑名", id, target));
                }
            }
            for name in info.prerequisites.keys() {
                if name.trim().is_empty() {
                    return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("实例 {} 的前置项名称不能为空", id));
                }
            }
            for value in [&info.source_id, &info.package_file, &info.operation_id] {
                if value.as_deref().is_some_and(str::is_empty) {
                    return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("实例 {} 的必填字段为空", id));
                }
            }
            if info.status.is_none() {
                return crate::xpkg::err_categorized(
                    "E_STATE_FAILED",
                    "state",
                    format!("实例 {} 缺少 status", id),
                );
            }
            if info
                .installed_at
                .as_deref()
                .is_some_and(|value| !crate::xpkg::is_utc_iso8601(value))
            {
                return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("实例 {} 的 installed_at 非法", id));
            }
            if let Some(digest) = &info.ledger_sha256 {
                validate_digest(&json!(digest), "package.ledger_sha256")?;
            }
            let fingerprint = info
                .install_fingerprint
                .as_ref()
                .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", format!("实例 {} 缺少 install_fingerprint", id)))?;
            validate_digest(&json!(fingerprint), "package.install_fingerprint")?;
            if let Some(digest) = &info.sha256 {
                validate_digest(&json!(digest), "package.sha256")?;
            }
            if let Some(digest) = &info.build_config_hash {
                validate_digest(&json!(digest), "package.build_config_hash")?;
            }
        }
        for (id, binding) in &self.environment_bindings {
            let instance = crate::identity::InstanceId::parse(id)?;
            if !matches!(instance, crate::identity::InstanceId::System { .. }) {
                return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("环境绑定键不是 system 实例: {}", id));
            }
            if binding["provider"] != "system" {
                return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("环境绑定 provider 不符: {}", id));
            }
            if binding["scope"].as_str() != instance.scope() {
                return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("环境绑定 scope 不符: {}", id));
            }
            for field in ["root", "target_root"] {
                let root = binding[field]
                    .as_str()
                    .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", format!("环境绑定 {} 缺少 {}", id, field)))?;
                if !Path::new(root).is_absolute() {
                    return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("环境绑定 {} 的 {} 不是绝对路径", id, field));
                }
            }
            validate_digest(&binding["definition_sha256"], "binding.definition_sha256")?;
            validate_binding_value(id, binding, true)?;
        }
        for id in self.baseline.keys() {
            crate::identity::InstanceId::parse(id)?;
        }
        for strategies in self.strategy_history.values() {
            for (id, strategy) in strategies {
                crate::identity::InstanceId::parse(id)?;
                if !["tar", "deb"].contains(&strategy.as_str()) {
                    return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("实例 {} 的历史策略非法", id));
                }
            }
        }
        Ok(())
    }
}

struct LedgerDigestBody<'a>(&'a serde_json::Map<String, Value>);

impl Serialize for LedgerDigestBody<'_> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in self.0 {
            if ["ledger_sha256", "spec", "type"].contains(&key.as_str()) {
                continue;
            }
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// 文件账摘要：覆盖除 `ledger_sha256`/`spec`/`type` 自身外的全部字段（借用序列化，不克隆整账本）。
pub fn ledger_digest(value: &Value) -> String {
    if let Some(object) = value.as_object() {
        let text = format!(
            "{}\n",
            serde_json::to_string_pretty(&LedgerDigestBody(object)).unwrap()
        );
        return crate::xpkg::sha256_bytes(text.as_bytes());
    }
    crate::action::canonical_json_sha256(value)
}

/// 已通过 `validate_file_ledger` 校验的文件账及其摘要（O2-05）。
#[derive(Debug, Clone)]
pub struct ValidatedFileLedger {
    value: Value,
    digest: String,
}

impl ValidatedFileLedger {
    pub fn validate(value: Value, instance_id: &str, root: &Path) -> Result<Self> {
        let digest = validate_file_ledger_with_digest(&value, instance_id, root, None)?;
        Ok(Self { value, digest })
    }

    pub fn into_value(self) -> Value {
        self.value
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }
}

pub(crate) fn validate_file_ledger(value: &Value, instance_id: &str, root: &Path) -> Result<()> {
    validate_file_ledger_with_digest(value, instance_id, root, None).map(|_| ())
}

fn validate_file_ledger_with_digest(
    value: &Value,
    instance_id: &str,
    root: &Path,
    known_digest: Option<&str>,
) -> Result<String> {
    let object = value
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "文件账必须是对象".to_string()))?;
    let allowed = [
        "spec",
        "type",
        "instance_id",
        "root",
        "logical_prefix",
        "physical_prefix",
        "files",
        "links",
        "conffiles",
        "directories",
        "manager",
        "deb_name",
        "operation_id",
        "ledger_sha256",
    ];
    if let Some(field) = object
        .keys()
        .find(|field| !allowed.contains(&field.as_str()))
    {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("文件账包含未知字段 {}", field));
    }
    if !crate::xpkg::spec_supported(value["spec"].as_str().unwrap_or(""))
        || value["type"] != "file-ledger"
    {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", "文件账 spec/type 不符".to_string());
    }
    if !["tar", "deb"].contains(&value["manager"].as_str().unwrap_or("")) {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", "文件账 manager 仅允许 tar|deb".to_string());
    }
    let instance = crate::identity::InstanceId::parse(instance_id)?;
    if !matches!(instance, crate::identity::InstanceId::Package { .. }) {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("system 绑定不能拥有 zxp 文件账: {}", instance_id));
    }
    if value["instance_id"].as_str() != Some(instance_id) {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
            "文件账 instance_id 与请求实例不符: {} != {}",
            value["instance_id"], instance_id
        ));
    }
    for field in ["logical_prefix", "physical_prefix"] {
        let prefix = value[field]
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", format!("文件账缺少 {}: {}", field, instance_id)))?;
        if !Path::new(prefix).is_absolute()
            || Path::new(prefix)
                .components()
                .any(|component| matches!(component, std::path::Component::ParentDir))
        {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("文件账 {} 非法: {}", field, prefix));
        }
    }
    if value["operation_id"]
        .as_str()
        .is_none_or(|operation| operation.is_empty())
    {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", "文件账缺少 operation_id".to_string());
    }
    let files = value["files"]
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "文件账 files 不是对象".to_string()))?;
    let links = value["links"]
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "文件账 links 不是对象".to_string()))?;
    for (relative, meta) in files {
        crate::identity::PackageRelativePath::parse(relative)?;
        let object = meta
            .as_object()
            .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", format!("文件账 files[{}] 必须是对象", relative)))?;
        let allowed = ["sha256", "size", "mode", "uid", "gid", "mtime", "kind"];
        if let Some(unknown) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("files[{}] 包含未知字段: {}", relative, unknown));
        }
        validate_digest(&object["sha256"], "file-ledger.files.sha256")?;
        if object["size"].as_u64().is_none() {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("files[{}].size 非法", relative));
        }
        if object["mode"].as_u64().is_none_or(|mode| mode > 0o7777) {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("files[{}].mode 非法", relative));
        }
        if object["uid"].as_u64().is_none() || object["gid"].as_u64().is_none() {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("files[{}] uid/gid 非法", relative));
        }
        if object["mtime"].as_i64().is_none() {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("files[{}].mtime 非法", relative));
        }
        if !["file", "link"].contains(&object["kind"].as_str().unwrap_or("")) {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("files[{}].kind 非法", relative));
        }
    }
    for (relative, target) in links {
        crate::identity::PackageRelativePath::parse(relative)?;
        crate::xpkg::validate_link_target(
            relative,
            target
                .as_str()
                .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "文件账链接目标不是字符串".to_string()))?,
        )?;
    }
    if files.keys().any(|relative| links.contains_key(relative)) {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", "文件账 files 与 links 存在重复路径".to_string());
    }
    let conffiles = value["conffiles"]
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "文件账 conffiles 必须是对象".to_string()))?;
    for (relative, meta) in conffiles {
        crate::identity::PackageRelativePath::parse(relative)?;
        if value["manager"] != "deb" && !files.contains_key(relative) {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("conffile 不在 files 中: {}", relative));
        }
        let object = meta
            .as_object()
            .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", format!("conffiles[{}] 必须是对象", relative)))?;
        for field in [
            "sha256_initial",
            "sha256_current",
            "mode",
            "uid",
            "gid",
            "state",
            "action_on_remove",
        ] {
            if object.get(field).is_none() {
                return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("conffiles[{}] 缺少 {}", relative, field));
            }
        }
        validate_digest(
            &object["sha256_initial"],
            "file-ledger.conffiles.sha256_initial",
        )?;
        validate_digest(
            &object["sha256_current"],
            "file-ledger.conffiles.sha256_current",
        )?;
        if object["mode"].as_u64().is_none_or(|mode| mode > 0o7777) {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("conffiles[{}].mode 非法", relative));
        }
        if !["pristine", "modified", "missing"].contains(&object["state"].as_str().unwrap_or("")) {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("conffiles[{}].state 非法", relative));
        }
        if !["keep", "purge"].contains(&object["action_on_remove"].as_str().unwrap_or("")) {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("conffiles[{}].action_on_remove 非法", relative));
        }
    }
    let directories = value["directories"]
        .as_array()
        .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "文件账 directories 必须是数组".to_string()))?;
    let mut seen = std::collections::BTreeSet::new();
    for directory in directories {
        let path = directory["path"]
            .as_str()
            .filter(|path| !path.is_empty())
            .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "directories.path 非法".to_string()))?;
        if !seen.insert(path.to_string()) {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("directories 包含重复路径: {}", path));
        }
        if directory["mode"].as_u64().is_none_or(|mode| mode > 0o7777)
            || directory["uid"].as_u64().is_none()
            || directory["gid"].as_u64().is_none()
        {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("directories[{}] 元数据非法", path));
        }
    }
    if value["root"].as_str() != Some(root.to_string_lossy().as_ref()) {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
            "文件账安装根不符:记录为 {},当前为 {}",
            value["root"].as_str().unwrap_or(""),
            root.display()
        ));
    }
    validate_digest(&value["ledger_sha256"], "file-ledger.ledger_sha256")?;
    let computed = match known_digest {
        Some(digest) => digest.to_string(),
        None => ledger_digest(value),
    };
    if value["ledger_sha256"].as_str() != Some(computed.as_str()) {
        return crate::xpkg::err_categorized("E_STATE_FAILED", "state", "文件账 ledger_sha256 与内容不符".to_string());
    }
    Ok(computed)
}

pub(crate) fn validate_embedded_ledger(
    value: &Value,
    instance_id: &str,
    root: &Path,
) -> Result<()> {
    validate_file_ledger(value, instance_id, root)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct State {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<String>,
    #[serde(default)]
    pub generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub next_history_seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<Value>,
    #[serde(default)]
    pub baseline: BTreeMap<String, String>,
    #[serde(default)]
    pub strategy_history: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub packages: BTreeMap<String, PkgInfo>,
    #[serde(default)]
    pub environment_bindings: BTreeMap<String, Value>,
    /// OD-03 C1：pending 集合保留在持久 installed-state；空闲时为空数组。
    /// 运行期权威 pending 判定仍来自 operations/*/transaction.json。
    #[serde(default)]
    pub pending_operations: Vec<String>,
}

pub(crate) fn validate_binding_value(id: &str, binding: &Value, require_detected: bool) -> Result<()> {
    let pointer = |field: &str| {
        format!(
            "/environment_bindings/{}/{}",
            id.replace('~', "~0").replace('/', "~1"),
            field
        )
    };
    let invalid = |field: &str, message: String| -> XpkgError {
        crate::xpkg::coded_err("E_BINDING_INVALID", "dependency", Some(&pointer(field)), message)
    };
    let Some(object) = binding.as_object() else {
        return Err(invalid("", format!("环境绑定 {} 必须是对象", id)));
    };
    let allowed = [
        "instance_id",
        "name",
        "provider",
        "scope",
        "source_id",
        "environment",
        "root",
        "build_root",
        "target_root",
        "expected_version",
        "definition_sha256",
        "definition",
        "detected_version",
    ];
    if let Some(field) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(invalid(field, format!("环境绑定 {} 包含未知字段 {}", id, field)));
    }
    if !matches!(binding["provider"].as_str(), Some("system")) {
        return Err(invalid("provider", format!("环境绑定 {} provider 必须为 system", id)));
    }
    for field in ["environment", "root", "target_root", "expected_version"] {
        if binding[field].as_str().is_none() {
            return Err(invalid(field, format!("环境绑定 {} 缺少字符串字段 {}", id, field)));
        }
    }
    if binding["environment"].as_str().unwrap_or("").is_empty() {
        return Err(invalid("environment", format!("环境绑定 {} environment 不能为空", id)));
    }
    for field in ["root", "target_root"] {
        if !binding[field].as_str().unwrap_or("").starts_with('/') {
            return Err(invalid(field, format!("环境绑定 {} 的 {} 必须是绝对路径", id, field)));
        }
    }
    valid_digest(&binding["definition_sha256"])
        .map_err(|message| invalid("definition_sha256", format!("环境绑定 {}: {}", id, message)))?;
    let Some(definition) = binding["definition"].as_object() else {
        return Err(invalid("definition", format!("环境绑定 {} 缺少 definition 对象", id)));
    };
    let version_kind = definition
        .get("version_kind")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("definition", format!("环境绑定 {} definition 缺少 version_kind", id)))?;
    if !["named", "semver"].contains(&version_kind) {
        return Err(invalid(
            "definition",
            format!("环境绑定 {} definition.version_kind 非法: {}", id, version_kind),
        ));
    }
    let detected = binding.get("detected_version");
    match (version_kind, detected) {
        ("named", None) => {}
        ("named", Some(_)) => {
            return Err(invalid(
                "detected_version",
                format!("环境绑定 {} 为 named，不得携带 detected_version", id),
            ))
        }
        ("semver", None) => {
            if require_detected {
                return Err(invalid(
                    "detected_version",
                    format!("环境绑定 {} 为 semver，缺少实测 detected_version", id),
                ));
            }
        }
        ("semver", Some(value)) => {
            let Some(text) = value.as_str() else {
                return Err(invalid(
                    "detected_version",
                    format!("环境绑定 {} detected_version 必须为非空 semver 字符串", id),
                ));
            };
            let valid = text.split('.').count() == 3
                && text.split('.').all(|part| {
                    !part.is_empty()
                        && part.bytes().all(|byte| byte.is_ascii_digit())
                        && (part == "0" || !part.starts_with('0'))
                });
            if !valid {
                return Err(invalid(
                    "detected_version",
                    format!("环境绑定 {} detected_version 非法: {}", id, text),
                ));
            }
        }
        _ => unreachable!(),
    }
    Ok(())
}

fn valid_digest(value: &Value) -> std::result::Result<(), String> {
    let valid = value.as_str().is_some_and(|digest| {
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    });
    if valid {
        Ok(())
    } else {
        Err("definition_sha256 必须是 64 位小写 sha256".to_string())
    }
}

impl State {
    /// V-DEC-04：恢复事务前业务字段；applied_media 高水位合并已移除。
    pub fn restore_business_from(&mut self, before: &State) {
        self.release = before.release.clone();
        self.profile = before.profile.clone();
        self.baseline = before.baseline.clone();
        self.strategy_history = before.strategy_history.clone();
        self.packages = before.packages.clone();
        self.environment_bindings = before.environment_bindings.clone();
        // D05：恢复后统一规范化为 []，不复活 before 中的 stale 数组。
        self.pending_operations = Vec::new();
    }
}

pub struct StateDb {
    pub dir: PathBuf,
    root: PathBuf,
}
impl StateDb {
    pub fn install_root(&self) -> &Path {
        &self.root
    }

    pub fn at(root: &Path) -> StateDb {
        let dir = if root == Path::new("/") {
            PathBuf::from(
                std::env::var("XPN_STATE_DIR").unwrap_or_else(|_| "/var/lib/xpn".to_string()),
            )
        } else {
            root.join(".xpn")
        };
        StateDb {
            dir,
            root: root.to_path_buf(),
        }
    }
    pub(crate) fn state_file(&self) -> PathBuf {
        self.dir.join("installed.json")
    }

    /// 只读判断是否存在已提交状态；remove/undo 在取锁前使用，避免空根建目录。
    pub fn has_state(&self) -> bool {
        self.state_file().is_file()
    }
    pub(crate) fn revision_file(&self) -> PathBuf {
        self.dir.join("state-revision")
    }
    pub fn revision(&self) -> Result<u64> {
        let path = self.revision_file();
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if !metadata.is_file() => {
                return Err(XpkgError::new_categorized("E_STATE_FAILED", "state", "state-revision 已损坏".to_string()));
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(0);
            }
            Err(error) => return Err(XpkgError::from_io_error("E_STATE_FAILED", "state", &error)),
        }
        crate::action::read_json(&path)?
            .as_u64()
            .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "state-revision 已损坏".to_string()))
    }
    /// 设计 §3.2 的 canonical EmptyState；用于 plan/check 的只读 state_sha256。
    pub fn empty_state_value(&self) -> Value {
        json!({
            "spec": crate::xpkg::SPEC_VERSION,
            "type": "installed-state",
            "root": self.root.to_string_lossy(),
            "generation": 0,
            "updated_at": "1970-01-01T00:00:00Z",
            "next_history_seq": 1,
            "baseline": {},
            "strategy_history": {},
            "packages": {},
            "environment_bindings": {},
            "pending_operations": [],
        })
    }
    pub fn state_sha256(&self) -> Result<String> {
        if self.state_file().is_file() {
            crate::xpkg::sha256_file(&self.state_file())
        } else {
            Ok(crate::action::canonical_json_sha256(
                &self.empty_state_value(),
            ))
        }
    }
    fn storage_fingerprint(&self) -> Result<String> {
        let mut entries: Vec<(String, String)> = Vec::new();
        for name in ["installed.json", "state-revision", "next-operation-id", "environments.json", "successful-install.json"] {
            let path = self.dir.join(name);
            if path.is_file() {
                entries.push((name.to_string(), crate::xpkg::sha256_file(&path)?));
            }
        }
        let files_root = self.dir.join("files");
        if files_root.is_dir() {
            for entry in walkdir::WalkDir::new(&files_root).follow_links(false).into_iter().flatten() {
                if entry.file_type().is_file() && entry.path().extension().is_some_and(|ext| ext == "json") {
                    let rel = entry.path().strip_prefix(&self.dir).unwrap_or(entry.path()).to_string_lossy().replace('\\', "/");
                    entries.push((rel, crate::xpkg::sha256_file(entry.path())?));
                }
            }
        }
        let operations = self.dir.join("operations");
        if operations.is_dir() {
            for entry in walkdir::WalkDir::new(&operations).follow_links(false).into_iter().flatten() {
                if entry.file_type().is_file() && entry.path().extension().is_some_and(|ext| ext == "json") {
                    let rel = entry.path().strip_prefix(&self.dir).unwrap_or(entry.path()).to_string_lossy().replace('\\', "/");
                    entries.push((rel, crate::xpkg::sha256_file(entry.path())?));
                }
            }
        }
        entries.sort();
        let text = serde_json::to_string(&entries)
            .map_err(|error| XpkgError::new_categorized("E_STATE_FAILED", "state", format!("无法序列化一致性快照: {}", error)))?;
        Ok(crate::xpkg::sha256_bytes(text.as_bytes()))
    }

    /// O4-04：只读命令一致性快照（有限重试，不等待写锁）。
    /// 读取前后 state/revision/ledger/ownership/environments/operations 指纹一致才接受；
    /// 并发写入期间重试，仍不稳定则返回既有结构化错误（不新增公开错误码）。
    pub fn consistent_read<T>(
        &self,
        mut read: impl FnMut() -> Result<T>,
    ) -> Result<T> {
        let mut last_read_error = None;
        for attempt in 0..3 {
            let before = self.storage_fingerprint()?;
            let value = read();
            let after = self.storage_fingerprint()?;
            if before == after {
                return value;
            }
            if let Err(error) = value {
                last_read_error = Some(error);
            }
            if attempt == 2 {
                break;
            }
        }
        if let Some(error) = last_read_error {
            return Err(error);
        }
        crate::xpkg::err_categorized(
            "E_STATE_FAILED",
            "state",
            "只读命令读取期间状态发生并发变更，有限重试后仍不一致；未修改任何状态，请重试".to_string(),
        )
    }
    pub(crate) fn set_revision(&self, revision: u64) -> Result<()> {
        crate::action::write_json_atomic(&self.revision_file(), &json!(revision))
    }
    pub fn load(&self) -> Result<State> {
        let path = self.state_file();
        if !path.is_file() {
            return Ok(State::default());
        }
        let value = crate::action::read_json(&path)?;
        let state = State::from_document(value)?;
        if let Some(root) = state.root.as_deref() {
            if root != self.root.to_string_lossy() {
                return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
                    "安装根已迁移:状态记录为 {},当前为 {}",
                    root,
                    self.root.display()
                ));
            }
        }
        Ok(state)
    }
    pub fn save(&self, state: &State) -> Result<()> {
        let mut value = serde_json::to_value(state).unwrap();
        value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        value["type"] = json!("installed-state");
        value["root"] = json!(self.root.to_string_lossy());
        if value["updated_at"].is_null() {
            value["updated_at"] = json!(now_iso()?);
        }
        if value["next_history_seq"].as_u64().unwrap_or(0) == 0 {
            value["next_history_seq"] = json!(self.next_history_seq()?);
        }
        // D05：成功写回统一规范化为 []，不传播旧 stale pending 值。
        value["pending_operations"] = json!([]);
        let state = State::from_document(value)?;
        state.validate()?;
        crate::atomic_fs::create_dir_all_synced(&self.dir)?;
        let mut value = serde_json::to_value(&state).unwrap();
        value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        value["type"] = json!("installed-state");
        crate::action::write_json_atomic(&self.state_file(), &value)
    }
    pub fn next_history_seq(&self) -> Result<u64> {
        let counter = self.dir.join("next-operation-id");
        match std::fs::symlink_metadata(&counter) {
            Ok(metadata) if !metadata.is_file() => {
                return Err(XpkgError::new_categorized("E_STATE_FAILED", "state", format!("操作序号计数器损坏: {}", counter.display())));
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                return Ok(1);
            }
            Err(error) => return Err(XpkgError::from_io_error("E_STATE_FAILED", "state", &error)),
        }
        let stored = crate::action::read_json(&counter)?
            .as_u64()
            .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", format!("操作序号计数器损坏: {}", counter.display())))?;
        Ok(stored.max(1))
    }
    /// 提交前把状态戳记为下一代数；generation 与 state-revision 同步。
    pub fn stamp_commit_state(&self, state: &mut State) -> Result<u64> {
        let generation = self
            .revision()?
            .checked_add(1)
            .ok_or_else(|| XpkgError::new_categorized("E_STATE_FAILED", "state", "state generation 已耗尽".to_string()))?;
        state.root = Some(self.root.to_string_lossy().to_string());
        state.generation = generation;
        state.updated_at = Some(now_iso()?);
        state.next_history_seq = self.next_history_seq()?;
        Ok(generation)
    }
    /// 恢复后把 generation 与已恢复的 revision 对齐（不制造新的提交代数）。
    pub fn stamp_recovered_state(&self, state: &mut State) -> Result<()> {
        state.root = Some(self.root.to_string_lossy().to_string());
        state.generation = self.revision()?;
        // 恢复必须保持 state.before 的业务字节不变（包含 next_history_seq），
        // 以便外部 Plan 的 state_sha256 前置条件在 T-DEC-03 重试时仍成立；
        // 下一次成功提交会按真实操作计数器重新戳记 next_history_seq。
        if state.next_history_seq == 0 {
            state.next_history_seq = self.next_history_seq()?;
        }
        Ok(())
    }
    fn ledger_path(&self, instance_id: &str) -> Result<PathBuf> {
        Ok(self
            .dir
            .join("files")
            .join(crate::identity::InstanceId::parse(instance_id)?.ledger_path()?))
    }
    pub fn empty_ledger(&self, instance_id: &str) -> Value {
        let mut value = json!({
            "spec": crate::xpkg::SPEC_VERSION,
            "type": "file-ledger",
            "instance_id": instance_id,
            "root": self.root.to_string_lossy(),
            "logical_prefix": "/",
            "physical_prefix": "/",
            "manager": "tar",
            "files": {},
            "links": {},
            "conffiles": {},
            "directories": [],
            "operation_id": "absent",
        });
        value["ledger_sha256"] = json!(ledger_digest(&value));
        value
    }
    pub fn files_db_validated(&self, instance_id: &str) -> Result<ValidatedFileLedger> {
        let path = self.ledger_path(instance_id)?;
        if !path.is_file() {
            let value = self.empty_ledger(instance_id);
            return ValidatedFileLedger::validate(value, instance_id, &self.root);
        }
        let value = crate::action::read_json(&path)?;
        if !crate::xpkg::spec_supported(value["spec"].as_str().unwrap_or(""))
            || value["type"] != "file-ledger"
        {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("文件账 spec/type 不符: {}", path.display()));
        }
        if !value["instance_id"].is_string() {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("文件账缺少 instance_id: {}", path.display()));
        }
        ValidatedFileLedger::validate(value, instance_id, &self.root)
    }
    pub fn files_db(&self, instance_id: &str) -> Result<Value> {
        let validated = self.files_db_validated(instance_id)?;
        let digest = validated.digest().to_string();
        let value = validated.into_value();
        if value["ledger_sha256"].as_str() != Some(digest.as_str()) {
            return crate::xpkg::err_categorized(
                "E_STATE_FAILED",
                "state",
                format!("文件账 {} 的 ledger_sha256 与校验摘要不一致", instance_id),
            );
        }
        Ok(value)
    }
    pub fn require_files_db(&self, instance_id: &str) -> Result<Value> {
        let path = self.ledger_path(instance_id)?;
        if !path.is_file() {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!("文件账缺失: {}", path.display()));
        }
        self.files_db(instance_id)
    }
    pub fn save_files_db(&self, instance_id: &str, db: &Value) -> Result<()> {
        self.save_files_db_owned(instance_id, db.clone())
    }
    /// 接受所有权以避免调用方再 clone；摘要仅计算一次并复用于校验。
    pub fn save_files_db_owned(&self, instance_id: &str, mut value: Value) -> Result<()> {
        let path = self.ledger_path(instance_id)?;
        value["spec"] = json!(crate::xpkg::SPEC_VERSION);
        value["type"] = json!("file-ledger");
        value["instance_id"] = json!(instance_id);
        value["root"] = json!(self.root.to_string_lossy());
        if value["operation_id"]
            .as_str()
            .is_none_or(|operation| operation.is_empty())
        {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", "文件账缺少 operation_id，拒绝写入 legacy 占位".to_string());
        }
        let digest = ledger_digest(&value);
        value["ledger_sha256"] = json!(digest);
        validate_file_ledger_with_digest(&value, instance_id, &self.root, Some(&digest))?;
        crate::action::write_json_atomic(&path, &value)
    }
    pub fn remove_files_db(&self, instance_id: &str) -> Result<()> {
        if let Ok(path) = self.ledger_path(instance_id) {
            crate::atomic_fs::remove_file_synced(&path)?;
        }
        Ok(())
    }
    pub fn hook_dir(&self, root: &Path, instance_id: &str) -> Result<PathBuf> {
        let relative = crate::identity::InstanceId::parse(instance_id)?.hook_path()?;
        if self.root == Path::new("/") {
            Ok(root.join(".xpn").join("hooks").join(relative))
        } else {
            Ok(self.dir.join("hooks").join(relative))
        }
    }
    pub fn deb_hook_dir(&self, root: &Path, instance_id: &str) -> Result<PathBuf> {
        let relative = crate::identity::InstanceId::parse(instance_id)?.hook_path()?;
        if self.root == Path::new("/") {
            Ok(self.dir.join("hooks").join(relative))
        } else {
            self.hook_dir(root, instance_id)
        }
    }
    pub fn deb_hook_dir_for_version(
        &self,
        root: &Path,
        instance_id: &str,
        version: &str,
    ) -> Result<PathBuf> {
        crate::identity::InstanceId::parse(instance_id)?;
        let base = self.deb_hook_dir(root, instance_id)?;
        if self.root == Path::new("/") {
            Ok(base.join(version))
        } else {
            Ok(base)
        }
    }
    pub fn deb_path(&self, instance_id: &str) -> Result<PathBuf> {
        crate::identity::InstanceId::parse(instance_id)?;
        Ok(self
            .dir
            .join("deb")
            .join(format!("{}.deb", instance_id.replace(['/', ':', '#'], "_"))))
    }
}

pub struct StateLock {
    pub(crate) _lock: crate::lock::FileLock,
}
impl StateDb {
    /// 状态目录创建必须由 TrustGate 之后的显式步骤调用（TG-INV-03）。
    pub fn ensure_dir(&self) -> Result<()> {
        crate::atomic_fs::create_dir_all_synced(&self.dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&self.dir, std::fs::Permissions::from_mode(0o700))
                .map_err(|e| XpkgError::from_io_error("E_STATE_FAILED", "state", &e))?;
        }
        Ok(())
    }

    pub fn lock(&self) -> Result<StateLock> {
        crate::pathguard::reject_symlink_root(&self.root)?;
        if let Ok(metadata) = std::fs::symlink_metadata(&self.dir) {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
                    "状态目录必须是真实目录且不得为符号链接: {}",
                    self.dir.display()
                ));
            }
        }
        if !self.dir.is_dir() {
            return crate::xpkg::err_categorized("E_STATE_FAILED", "state", format!(
                "状态目录不存在，拒绝隐式创建: {}",
                self.dir.display()
            ));
        }
        let lock = crate::lock::FileLock::acquire(
            &self.dir.join("state.lock"),
            crate::lock::LockKind::State,
        )?;
        crate::action::cleanup_stale_temps(&self.dir);
        crate::action::cleanup_stale_temps_tree(&self.dir.join("files"));
        crate::action::cleanup_stale_temps_tree(&self.dir.join("operations"));
        crate::action::cleanup_stale_temps_tree(&self.dir.join("tmp"));
        crate::action::recover_publications(&self.dir)?;
        Ok(StateLock { _lock: lock })
    }
}
pub fn deviation(state: &State, instance_id: &str, version: &str) -> Option<String> {
    if state.baseline.is_empty() {
        return None;
    }
    match state.baseline.get(instance_id) {
        None => Some("不在基线".to_string()),
        Some(want) if want != version => Some(format!("基线={}", want)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn sample_ledger() -> Value {
        let mut value = json!({
            "spec": "xpn/4",
            "type": "file-ledger",
            "instance_id": "package:app#default",
            "root": "/tmp/xpn-state-test",
            "logical_prefix": "/",
            "physical_prefix": "/",
            "manager": "tar",
            "files": {
                "share/app": {
                    "sha256": "a".repeat(64),
                    "size": 4,
                    "mode": 420,
                    "uid": 0,
                    "gid": 0,
                    "mtime": 0,
                    "kind": "file"
                }
            },
            "links": {},
            "conffiles": {},
            "directories": [],
            "operation_id": "1-1"
        });
        value["ledger_sha256"] = json!(ledger_digest(&value));
        value
    }

    #[test]
    fn borrowed_ledger_digest_matches_clone_reference() {
        let value = sample_ledger();
        let mut reference = value.clone();
        if let Some(object) = reference.as_object_mut() {
            object.remove("ledger_sha256");
            object.remove("spec");
            object.remove("type");
        }
        assert_eq!(
            ledger_digest(&value),
            crate::action::canonical_json_sha256(&reference)
        );
    }

    #[test]
    fn validated_file_ledger_exposes_digest_and_value() {
        let value = sample_ledger();
        let expected_digest = value["ledger_sha256"].as_str().unwrap().to_string();
        let validated = ValidatedFileLedger::validate(
            value.clone(),
            "package:app#default",
            Path::new("/tmp/xpn-state-test"),
        )
        .unwrap();
        assert_eq!(validated.digest(), expected_digest);
        assert_eq!(validated.into_value(), value);
    }

    #[test]
    fn consistent_read_retries_three_times_then_fails_closed() {
        let directory = tempfile::tempdir().unwrap();
        let db = StateDb::at(directory.path());
        db.ensure_dir().unwrap();
        let mut state = State::default();
        state.root = Some(directory.path().to_string_lossy().to_string());
        state.generation = 0;
        state.next_history_seq = 1;
        state.updated_at = Some("2026-01-01T00:00:00Z".to_string());
        db.save(&state).unwrap();
        let mut calls = 0;
        let error = db
            .consistent_read(|| {
                calls += 1;
                let mut value = crate::action::read_json(&db.state_file())?;
                value["updated_at"] = json!(format!("2026-01-01T00:00:{:02}Z", calls));
                crate::action::write_json_atomic(&db.state_file(), &value)?;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(calls, 3);
        assert_eq!(error.code, "E_STATE_FAILED");
        assert!(error.message.contains("并发变更"), "{}", error.message);
    }

    #[test]
    fn consistent_read_detects_ledger_change_and_retries_once() {
        let directory = tempfile::tempdir().unwrap();
        let db = StateDb::at(directory.path());
        db.ensure_dir().unwrap();
        let ledger = db.dir.join("files").join("index.json");
        let mut calls = 0;
        let observed = db
            .consistent_read(|| {
                calls += 1;
                if calls == 1 {
                    crate::action::write_json_atomic(&ledger, &json!({"paths": {}}))?;
                }
                Ok(calls)
            })
            .unwrap();
        assert_eq!(observed, 2);
        assert_eq!(calls, 2);
    }

    #[test]
    fn consistent_read_does_not_hide_stable_read_error() {
        let directory = tempfile::tempdir().unwrap();
        let db = StateDb::at(directory.path());
        db.ensure_dir().unwrap();
        let mut calls = 0;
        let error = db
            .consistent_read(|| -> Result<()> {
                calls += 1;
                crate::xpkg::err_categorized("E_STATE_FAILED", "state", "稳定读取失败".to_string())
            })
            .unwrap_err();
        assert_eq!(calls, 1);
        assert!(error.message.contains("稳定读取失败"));
    }
}

#[cfg(test)]
mod save_tests {
    use super::*;

    #[test]
    fn save_normalizes_stale_pending_operations_to_empty_array() {
        let directory = tempfile::tempdir().unwrap();
        let db = StateDb::at(directory.path());
        db.ensure_dir().unwrap();
        let mut state = State::default();
        state.root = Some(directory.path().to_string_lossy().to_string());
        state.generation = 0;
        state.next_history_seq = 1;
        state.updated_at = Some("2026-01-01T00:00:00Z".to_string());
        state.pending_operations = vec!["stale-legacy-id".to_string()];
        db.save(&state).unwrap();
        let saved = crate::action::read_json(&db.state_file()).unwrap();
        assert_eq!(saved["pending_operations"], serde_json::json!([]));
    }
}
