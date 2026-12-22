//! 计划 v4：把部署契约绑定到具体 install_root 与当前状态。

use crate::contract::Contract;
use crate::profile::{physical_path, physical_prefix};
use crate::state::StateDb;
use crate::xpkg::{self, Result, XpkgError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const PLAN_SPEC: &str = "xpn/4";

fn valid_plan_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn validate_plan_time(value: &str, field: &str) -> Result<()> {
    if !xpkg::is_utc_iso8601(value) {
        return Err(xpkg::coded_err(
            "E_CLOCK_UNAVAILABLE",
            "clock",
            Some(field),
            format!("计划 {} 非法: {}", field, value),
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub spec: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub command: String,
    pub plan_id: String,
    pub derived_from_created_at: Option<String>,
    pub tool_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contract: Option<ContractRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaRef>,
    /// remove 计划的目标实例（目标 + 私有闭包的根）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_operate_id: Option<String>,
    pub install_root: String,
    pub platform: Platform,
    pub preconditions: Preconditions,
    pub actions: Vec<Action>,
    pub environment_bindings: Value,
    pub hooks: Vec<PlanHook>,
    pub notices: Vec<Notice>,
    pub plan_digest: String,
}

/// plan.v4 `platform` 投影：宿主平台，同一 host 上稳定。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    pub arch: String,
    pub os: String,
    pub os_version: String,
    pub libc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libc_min: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Notice {
    pub level: String,
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ContractRef {
    pub sha256: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MediaRef {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Preconditions {
    pub state_revision: u64,
    pub state_sha256: String,
    pub paths: Vec<PreconditionPath>,
}

/// plan.v4 `preconditions.paths[]`：观测路径的结构化投影。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct PreconditionPath {
    pub path: String,
    pub kind: String,
    pub expected: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Action {
    pub instance_id: String,
    pub name: String,
    pub version: String,
    pub build_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_environment_sha256: Option<String>,
    pub action: String,
    pub reason: String,
    pub strategy: String,
    pub logical_prefix: String,
    pub physical_prefix: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_fingerprint: Option<String>,
    pub preconditions: ActionPreconditions,
    pub dependencies: BTreeMap<String, DependencyRef>,
    pub entries: Vec<PlanEntry>,
    pub directories: Vec<PlanDirectory>,
    pub remove: Vec<String>,
    pub keep: Vec<String>,
    pub conffiles: Vec<PlanConffile>,
    pub hooks: Vec<PlanHook>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ActionPreconditions {
    pub instance_present: bool,
    pub instance_state_sha256: Option<String>,
    pub paths: Vec<PreconditionPath>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DependencyRef {
    pub name: String,
    pub range: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlanEntry {
    pub path: String,
    pub physical: String,
    pub kind: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_final: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_final: Option<u64>,
    pub mtime: i64,
    pub substitute: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlanDirectory {
    pub physical: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub empty: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlanConffile {
    pub physical: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlanHook {
    pub trigger: String,
    pub instance_id: String,
    pub member: String,
    pub sha256: String,
    pub timeout: u64,
    pub failure: String,
    pub cwd: String,
    pub env: crate::contract::HookEnv,
    pub purity: String,
    pub outputs: Vec<String>,
    pub order: u32,
    pub idempotent: bool,
    pub exclusive: bool,
}

impl Plan {
    pub fn canonical_value(&self) -> Result<Value> {
        let mut value = serde_json::to_value(self)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("计划序列化失败: {}", e)))?;
        if let Some(object) = value.as_object_mut() {
            object.remove("plan_digest");
        }
        Ok(value)
    }

    pub fn recompute_digest(&mut self) -> Result<()> {
        let value = self.canonical_value()?;
        let text = serde_json::to_string(&value)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("计划序列化失败: {}", e)))?;
        self.plan_digest = format!("sha256:{}", xpkg::sha256_bytes(text.as_bytes()));
        Ok(())
    }

    pub fn to_canonical_json(&self) -> Result<String> {
        let value = serde_json::to_value(self)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("计划序列化失败: {}", e)))?;
        serde_json::to_string(&value).map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("计划序列化失败: {}", e)))
    }

    /// 读取外部计划并验证结构 + `plan_digest` 自摘要。
    ///
    /// `verify`、`apply`、`stage` 共用这一入口，避免只信任计划自声明摘要。
    pub fn load_validated(path: &Path) -> Result<Plan> {
        let value: Value =
            crate::json_io::read_strict_json_for(path, "E_PLAN_INVALID", "plan")?;
        match value.get("plan_digest").and_then(Value::as_str) {
            Some(digest) if valid_plan_digest(digest) => {}
            other => {
                return Err(xpkg::coded_err(
                    "E_PLAN_DIGEST_INVALID",
                    "plan_digest",
                    Some("plan_digest"),
                    format!("plan_digest 非法或缺失: {:?}", other),
                ));
            }
        }
        if let Some(actions) = value.get("actions").and_then(Value::as_array) {
            for (index, action) in actions.iter().enumerate() {
                let kind = action["action"].as_str().unwrap_or("");
                if matches!(kind, "remove" | "restore")
                    && action.as_object().is_some_and(|object| object.contains_key("install_fingerprint"))
                {
                    return Err(xpkg::coded_err(
                        "E_STATE_FIELD_INVALID",
                        "state",
                        Some(&format!("/actions/{}/install_fingerprint", index)),
                        format!("{} action 不允许携带 install_fingerprint（D03 方案 C）", kind),
                    ));
                }
            }
        }
        let mut plan: Plan = serde_json::from_value(value)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("计划 JSON 非法: {}", e)))?;
        if !valid_plan_digest(&plan.plan_digest) {
            return Err(xpkg::coded_err(
                "E_PLAN_DIGEST_INVALID",
                "plan_digest",
                Some("plan_digest"),
                format!("plan_digest 非法或缺失: {:?}", plan.plan_digest),
            ));
        }
        plan.validate()?;
        let declared = plan.plan_digest.clone();
        plan.recompute_digest()?;
        if declared != plan.plan_digest {
            return Err(xpkg::coded_err(
                "E_PLAN_DIGEST_MISMATCH",
                "plan_digest",
                Some("plan_digest"),
                format!(
                    "plan_digest 与计划内容不符: 声明 {} 实际 {}",
                    declared, plan.plan_digest
                ),
            ));
        }
        Ok(plan)
    }

    pub fn validate(&self) -> Result<()> {
        if self.spec != PLAN_SPEC || self.kind != "plan" {
            return Err(xpkg::unsupported(
                "计划 spec/type 必须为 xpn/4 plan".to_string(),
            ));
        }
        if !["install", "remove", "undo"].contains(&self.command.as_str()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 command 非法: {}", self.command));
        }
        if self.plan_id.trim().is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划缺少 plan_id".to_string());
        }
        if self.command == "install" {
            let Some(derived) = self.derived_from_created_at.as_deref() else {
                return Err(xpkg::coded_err(
                    "E_CLOCK_UNAVAILABLE",
                    "clock",
                    Some("derived_from_created_at"),
                    "install 计划缺少 derived_from_created_at".to_string(),
                ));
            };
            validate_plan_time(derived, "derived_from_created_at")?;
        } else if self.derived_from_created_at.is_some() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "{} 计划 derived_from_created_at 必须为 null",
                self.command
            ));
        }
        if !valid_plan_digest(&self.plan_digest) {
            return Err(xpkg::coded_err(
                "E_PLAN_DIGEST_INVALID",
                "plan_digest",
                Some("plan_digest"),
                format!("plan_digest 非法: {:?}", self.plan_digest),
            ));
        }
        if self.tool_version.trim().is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划缺少 tool_version".to_string());
        }
        if !self.install_root.starts_with('/') {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "计划 install_root 必须是绝对路径: {}",
                self.install_root
            ));
        }
        self.platform.validate()?;
        if self.command == "install" {
            let Some(bindings) = self.environment_bindings.as_object() else {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "install 计划 environment_bindings 必须是对象".to_string());
            };
            for (id, binding) in bindings {
                crate::state::validate_binding_value(id, binding, true)?;
            }
        }
        for notice in &self.notices {
            if !["info", "warning", "error"].contains(&notice.level.as_str()) {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 notice level 非法: {}", notice.level));
            }
            if notice.code.trim().is_empty() || notice.message.trim().is_empty() {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 notice 的 code/message 不能为空".to_string());
            }
        }
        if self.command == "install" {
            if self.contract.is_none() || self.media.is_none() {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "install 计划缺少 contract/media".to_string());
            }
            match self.deployment_id.as_deref() {
                None => return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "install 计划缺少 deployment_id".to_string()),
                Some(value) => crate::contract::validate_deployment_id(value)?,
            }
        } else if self.contract.is_some() || self.media.is_some() {
            // plan.v4：remove/undo 不得携带 media/contract。
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("{} 计划不得携带 media/contract", self.command));
        }
        if self.command == "remove" && self.target.as_deref().unwrap_or("").is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "remove 计划缺少 target".to_string());
        }
        if self.command != "remove" && self.target.is_some() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("{} 计划不得携带 target", self.command));
        }
        if self.command == "undo" && self.source_operate_id.as_deref().unwrap_or("").is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "undo 计划缺少 source_operate_id");
        }
        if self.command != "undo" && self.source_operate_id.is_some() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("{} 计划不得携带 source_operate_id", self.command));
        }
        if let Some(contract) = &self.contract {
            if !crate::xpkg::is_sha256(&contract.sha256) {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 contract.sha256 非法".to_string());
            }
            if !contract.digest.starts_with("sha256:") || contract.digest.len() != 71 {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 contract.digest 非法".to_string());
            }
        }
        if let Some(media) = &self.media {
            if !["xpse", "dir"].contains(&media.kind.as_str()) {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 media.kind 非法: {}", media.kind));
            }
        }
        if self.preconditions.state_sha256.len() != 64 {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 preconditions.state_sha256 非法".to_string());
        }
        validate_paths(&self.preconditions.paths, "preconditions.paths")?;
        let mut physical_owners: BTreeMap<&str, &str> = BTreeMap::new();
        let mut action_entry_paths: BTreeSet<(&str, &str)> = BTreeSet::new();
        for action in &self.actions {
            for entry in &action.entries {
                if !action_entry_paths.insert((&action.instance_id, &entry.path)) {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                        "计划条目路径重复: {}:{}",
                        action.instance_id, entry.path
                    ));
                }
                if let Some(previous) = physical_owners.insert(&entry.physical, &action.instance_id)
                {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                        "计划物理路径冲突: {} 同时属于 {} 和 {}",
                        entry.physical, previous, action.instance_id
                    ));
                }
            }
        }
        for action in &self.actions {
            let allowed: &[&str] = if self.command == "remove" {
                &["remove"]
            } else if self.command == "undo" {
                // plan.v4 的 action 枚举使用 restore；undo 是命令名。
                &["restore"]
            } else {
                &["install", "upgrade", "downgrade", "reinstall", "skip"]
            };
            if !allowed.contains(&action.action.as_str()) {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("未知 action: {}", action.action));
            }
            action.validate(&self.command)?;
        }
        for hook in &self.hooks {
            hook.validate()?;
        }
        Ok(())
    }
}

impl Platform {
    pub fn validate(&self) -> Result<()> {
        if !["amd64", "arm64"].contains(&self.arch.as_str()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 platform.arch 非法: {}", self.arch));
        }
        if self.os != "linux" {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 platform.os 非法: {}", self.os));
        }
        if self.os_version.trim().is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 platform.os_version 不能为空".to_string());
        }
        if self.libc != "glibc" {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 platform.libc 非法: {}", self.libc));
        }
        if let Some(min) = &self.libc_min {
            if min.trim().is_empty() {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 platform.libc_min 不能为空".to_string());
            }
        }
        Ok(())
    }
}

impl Action {
    fn validate(&self, command: &str) -> Result<()> {
        if self.instance_id.trim().is_empty() || self.name.trim().is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 action 缺少 instance_id/name".to_string());
        }
        if !is_version(&self.version) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 action version 非法: {}", self.version));
        }
        if self.build_id.trim().is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 action {} 缺少 build_id", self.instance_id));
        }
        if let Some(value) = &self.build_environment_sha256 {
            if !crate::xpkg::is_sha256(value) {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 的 build_environment_sha256 非法",
                    self.instance_id
                ));
            }
        }
        if !["tar", "deb"].contains(&self.strategy.as_str()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 action strategy 非法: {}", self.strategy));
        }
        if !self.logical_prefix.starts_with('/') || !self.physical_prefix.starts_with('/') {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "计划 action {} 前缀必须是绝对路径",
                self.instance_id
            ));
        }
        let install_like = ["install", "upgrade", "downgrade", "reinstall", "skip"]
            .contains(&self.action.as_str());
        if install_like {
            let Some(fingerprint) = self.install_fingerprint.as_deref() else {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 缺少合法的 install_fingerprint",
                    self.instance_id
                ));
            };
            if !crate::xpkg::is_sha256(fingerprint) {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 缺少合法的 install_fingerprint",
                    self.instance_id
                ));
            }
        } else if matches!(self.action.as_str(), "remove" | "restore")
            && self.install_fingerprint.is_some()
        {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "remove/undo action {} 不允许携带 install_fingerprint",
                self.instance_id
            ));
        }
        let reasons: &[&str] = match self.action.as_str() {
            "install" => &["new"],
            "upgrade" | "downgrade" => &["version"],
            "reinstall" => &["content", "layout", "strategy", "integrity", "dependency"],
            "skip" => &["explicit"],
            "remove" => &["explicit"],
            _ => &[
                "new",
                "version",
                "content",
                "layout",
                "strategy",
                "integrity",
                "dependency",
                "explicit",
                "interrupted",
            ],
        };
        if !reasons.contains(&self.reason.as_str()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "计划 action {} 的 reason 与 action 不匹配: {} {}",
                self.instance_id, self.action, self.reason
            ));
        }
        if command == "install" && self.action == "remove" {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "install 计划不得包含 remove action".to_string());
        }
        if self
            .preconditions
            .instance_state_sha256
            .as_deref()
            .is_some_and(|sha| !crate::xpkg::is_sha256(sha))
        {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "计划 action {} 的 instance_state_sha256 非法",
                self.instance_id
            ));
        }
        validate_paths(
            &self.preconditions.paths,
            &format!("actions[{}].preconditions.paths", self.instance_id),
        )?;
        for (target, dependency) in &self.dependencies {
            if target.trim().is_empty() || dependency.name.trim().is_empty() {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 action {} 的依赖条目非法", self.instance_id));
            }
        }
        for entry in &self.entries {
            entry.validate()?;
        }
        for directory in &self.directories {
            if !directory.physical.starts_with('/') {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 的目录必须是绝对路径: {}",
                    self.instance_id, directory.physical
                ));
            }
            if directory.mode > 0o7777 {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 的目录 mode 非法: {}",
                    self.instance_id, directory.physical
                ));
            }
        }
        for path in self.remove.iter().chain(self.keep.iter()) {
            if !path.starts_with('/') {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 的路径必须是绝对路径: {}",
                    self.instance_id, path
                ));
            }
        }
        for conffile in &self.conffiles {
            if !conffile.physical.starts_with('/') {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 的 conffile 必须是绝对路径",
                    self.instance_id
                ));
            }
            if !["keep", "replace", "install", "purge"].contains(&conffile.action.as_str()) {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 的 conffile action 非法: {}",
                    self.instance_id, conffile.action
                ));
            }
            if conffile.new.as_deref().is_some_and(str::is_empty) {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "计划 action {} 的 conffile new 不能为空",
                    self.instance_id
                ));
            }
        }
        Ok(())
    }
}

impl PlanEntry {
    fn validate(&self) -> Result<()> {
        if self.path.trim().is_empty() || !self.physical.starts_with('/') {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划条目路径非法: {}", self.physical));
        }
        match self.kind.as_str() {
            "file" => {
                let sha = self.sha256_final.as_deref().ok_or_else(|| {
                    xpkg::XpkgError::new_categorized("E_PLAN_INVALID", "plan", format!("文件条目缺少 sha256_final: {}", self.path))
                })?;
                if !crate::xpkg::is_sha256(sha) {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("文件条目 sha256_final 非法: {}", self.path));
                }
                if self.size_final.is_none() {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("文件条目缺少 size_final: {}", self.path));
                }
                if self.target.is_some() {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("文件条目不得携带 target: {}", self.path));
                }
            }
            "link" => {
                // link 只有 target；不得伪造文件摘要（OD-02 B1）。
                if self.target.as_deref().is_none_or(str::is_empty) {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("链接条目缺少 target: {}", self.path));
                }
                if self.sha256_final.is_some() || self.size_final.is_some() {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                        "链接条目不得伪造 sha256_final/size_final: {}",
                        self.path
                    ));
                }
            }
            "dir" => {
                // 显式目录条目仅做 Schema/外部计划兼容；M2 不生成、不执行。
                if self.sha256_final.is_some() || self.size_final.is_some() {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                        "目录条目不得携带 sha256_final/size_final: {}",
                        self.path
                    ));
                }
                if self.target.is_some() {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("目录条目不得携带 target: {}", self.path));
                }
            }
            other => {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划条目 kind 非法: {}", other));
            }
        }
        if self.mode > 0o7777 {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划条目 mode 非法: {}", self.path));
        }
        Ok(())
    }
}

/// `stage` 只物化 file/link；install/apply 的 M3 执行器会创建显式 dir 条目。
#[cfg(test)]
pub fn ensure_dir_entries_deferred(entries: &[PlanEntry]) -> Result<()> {
    if let Some(entry) = entries.iter().find(|entry| entry.kind == "dir") {
        return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
            "stage 不物化显式 dir 条目；install/apply 会按声明的 mode/uid/gid 创建目录: {}",
            entry.path
        ));
    }
    Ok(())
}

impl PlanHook {
    pub fn validate(&self) -> Result<()> {
        const TRIGGERS: [&str; 7] = [
            "pre_stage",
            "post_stage",
            "pre_commit",
            "post_commit",
            "post_install",
            "pre_remove",
            "post_remove",
        ];
        if !TRIGGERS.contains(&self.trigger.as_str()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 hook trigger 非法: {}", self.trigger));
        }
        if self.instance_id.trim().is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 hook 缺少 instance_id".to_string());
        }
        if self.member.trim().is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 hook member 不能为空".to_string());
        }
        if !crate::xpkg::is_sha256(&self.sha256) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 hook sha256 非法: {}", self.member));
        }
        if self.timeout == 0 {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 hook timeout 必须大于 0: {}", self.member));
        }
        if !["fail", "warn"].contains(&self.failure.as_str()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 hook failure 非法: {}", self.failure));
        }
        if !self.cwd.starts_with('/') {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 hook cwd 必须是绝对路径: {}", self.cwd));
        }
        if !["pure", "bounded", "impure"].contains(&self.purity.as_str()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("计划 hook purity 非法: {}", self.purity));
        }
        if self.outputs.iter().any(|output| output.is_empty()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "计划 hook outputs 不能包含空字符串".to_string());
        }
        Ok(())
    }
}

fn validate_paths(paths: &[PreconditionPath], field: &str) -> Result<()> {
    for path in paths {
        if path.path.trim().is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("{} 路径不能为空", field));
        }
        if !["absent", "file", "dir", "link"].contains(&path.kind.as_str()) {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("{} 的 kind 非法: {}", field, path.kind));
        }
        if path.expected.is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("{} 的 expected 不能为空: {}", field, path.path));
        }
    }
    Ok(())
}

fn is_version(value: &str) -> bool {
    let mut parts = value.split('.');
    let valid = |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
    matches!((parts.next(), parts.next(), parts.next(), parts.next()), (Some(a), Some(b), Some(c), None) if valid(a) && valid(b) && valid(c))
}

/// 生成 install 计划。`db` 只读，不创建任何状态。
#[allow(clippy::too_many_arguments)]
pub fn build_install(
    contract: &Contract,
    contract_sha256: &str,
    media: MediaRef,
    install_root: &Path,
    db: &StateDb,
    overrides: &BTreeMap<String, String>,
    facts: &crate::preflight::MediaFacts,
    environment_bindings: Value,
) -> Result<Plan> {
    contract.validate()?;
    match std::fs::metadata(install_root) {
        Ok(metadata) if !metadata.is_dir() => {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "install_root 必须是目录: {}",
                install_root.display()
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "无法读取 install_root {}: {}",
                install_root.display(),
                error
            ));
        }
    }
    let euid = unsafe { libc::geteuid() };
    let egid = unsafe { libc::getegid() };
    if euid != 0 {
        for entry in &contract.entries {
            if entry.uid != euid || entry.gid != egid {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "非 root 安装要求契约 uid/gid 等于当前用户: {} 是 {}:{}",
                    entry.path, entry.uid, entry.gid
                ));
            }
        }
        for directory in &contract.directories {
            if directory.uid != euid || directory.gid != egid {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "非 root 安装要求契约 uid/gid 等于当前用户: {} 是 {}:{}",
                    if directory.path.is_empty() {
                        "/"
                    } else {
                        directory.path.as_str()
                    },
                    directory.uid,
                    directory.gid
                ));
            }
        }
    }
    let state = db.load()?;
    let revision = db.revision()?;
    let state_sha256 = db.state_sha256()?;
    let platform = current_platform()?;
    let mut actions = Vec::new();
    let mut hooks = Vec::new();
    let mut paths: BTreeMap<String, PreconditionPath> = BTreeMap::new();

    for package in &contract.packages {
        let info = state.packages.get(&package.instance_id);
        let strategy = overrides
            .get(&package.instance_id)
            .or_else(|| overrides.get(&package.name))
            .cloned()
            .unwrap_or_else(|| package.strategy.clone());
        let prefix = physical_prefix(install_root, &package.logical_prefix)?
            .to_string_lossy()
            .to_string();
        let drift = if info.is_some() {
            local_drift(db, install_root, package, contract)?
        } else {
            Drift::default()
        };
        let dependency_changed = info.is_some_and(|info| {
            let empty = BTreeMap::new();
            let logical = facts.dependencies.get(&package.instance_id).unwrap_or(&empty);
            let ranges = facts.ranges.get(&package.instance_id).unwrap_or(&empty);
            let expected: BTreeMap<String, (String, String)> = logical
                .iter()
                .map(|(name, target)| {
                    (
                        target.clone(),
                        (
                            name.clone(),
                            ranges.get(name).cloned().unwrap_or_default(),
                        ),
                    )
                })
                .collect();
            let actual: BTreeMap<String, (String, String)> = info
                .dependencies
                .iter()
                .map(|(target, dep)| {
                    (target.clone(), (dep.name.clone(), dep.range.clone()))
                })
                .collect();
            expected != actual
        });
        let (action, reason) = decide_action(
            &package.version,
            &package.sha256,
            &package.build_id,
            &strategy,
            info,
            &drift,
            dependency_changed,
        );
        let instances_entries: Vec<&crate::contract::Entry> = contract
            .entries
            .iter()
            .filter(|entry| entry.instance_id == package.instance_id)
            .collect();
        let mut entries = Vec::new();
        let mut directories = Vec::new();
        let mut action_paths: BTreeMap<String, PreconditionPath> = BTreeMap::new();
        if action != "skip" {
            for entry in &instances_entries {
                let physical = physical_path(install_root, &package.logical_prefix, &entry.path)?
                    .to_string_lossy()
                    .to_string();
                action_paths.insert(physical.clone(), precondition_for(&physical)?);
                entries.push(PlanEntry {
                    path: entry.path.clone(),
                    physical,
                    kind: entry.kind.clone(),
                    mode: entry.mode,
                    uid: entry.uid,
                    gid: entry.gid,
                    sha256_final: entry.sha256_final.clone(),
                    size_final: entry.size_final,
                    mtime: entry.mtime,
                    substitute: entry.substitute,
                    target: entry.target.clone(),
                });
            }
            for directory in contract
                .directories
                .iter()
                .filter(|directory| directory.instance_id == package.instance_id)
            {
                let physical = if directory.path.is_empty() || directory.path == "/" {
                    PathBuf::from(&prefix)
                } else {
                    physical_path(install_root, &package.logical_prefix, &directory.path)?
                };
                let physical = physical.to_string_lossy().to_string();
                action_paths.insert(physical.clone(), precondition_for(&physical)?);
                let empty = !instances_entries.iter().any(|entry| {
                    directory.path.is_empty()
                        || entry.path == directory.path
                        || entry
                            .path
                            .strip_prefix(&format!("{}/", directory.path))
                            .is_some()
                });
                directories.push(PlanDirectory {
                    physical,
                    mode: directory.mode,
                    uid: directory.uid,
                    gid: directory.gid,
                    empty,
                });
            }
        }
        for (path, observation) in &action_paths {
            paths.insert(path.clone(), observation.clone());
        }
        let mut new_paths: BTreeSet<String> = entries.iter().map(|entry| entry.path.clone()).collect();
        for directory in contract
            .directories
            .iter()
            .filter(|directory| directory.instance_id == package.instance_id)
        {
            new_paths.insert(directory.path.clone());
        }
        // REF-SEM-004 / D-UR-04/05：旧受管文件（含用户修改）统一进入 remove，
        // 不再生成 keep；keep 字段仅保留以兼容冻结 plan.v4 Schema，运行时恒为空。
        let remove = if action == "skip" {
            Vec::new()
        } else {
            removal_sets(
                install_root,
                &package.logical_prefix,
                &package.instance_id,
                db,
                &new_paths,
            )?
        };
        let conffiles = if action == "skip" {
            Vec::new()
        } else {
            conffile_decisions(
                install_root,
                &package.logical_prefix,
                &package.instance_id,
                contract,
                db,
            )?
        };
        if action != "skip" {
            hooks.extend(plan_hooks(
                contract,
                package,
                &prefix,
                install_root,
                action,
                info.map(|info| info.version.as_str()),
            )?);
        }
        let fingerprint = install_fingerprint(package, &strategy, contract, facts)?;
        actions.push(Action {
            instance_id: package.instance_id.clone(),
            name: package.name.clone(),
            version: package.version.clone(),
            build_id: package.build_id.clone(),
            build_environment_sha256: package.build_environment_sha256.clone(),
            action: action.to_string(),
            reason: reason.to_string(),
            strategy,
            logical_prefix: package.logical_prefix.clone(),
            physical_prefix: prefix,
            install_fingerprint: Some(fingerprint),
            preconditions: ActionPreconditions {
                instance_present: info.is_some(),
                instance_state_sha256: instance_state_sha256(&state, &package.instance_id)?,
                paths: action_paths.into_values().collect(),
            },
            dependencies: install_dependencies(&package.instance_id, facts),
            entries,
            directories,
            remove,
            keep: Vec::new(),
            conffiles,
            hooks: Vec::new(),
        });
    }

    actions.sort_by(|a, b| {
        let position = |id: &str| {
            facts
                .order
                .iter()
                .position(|candidate| candidate == id)
                .unwrap_or(usize::MAX)
        };
        (position(&a.instance_id), a.instance_id.as_str())
            .cmp(&(position(&b.instance_id), b.instance_id.as_str()))
    });
    check_file_conflicts(install_root, &actions, &state, db)?;
    check_installed_dependents(&actions, &state)?;
    hooks.sort_by(|a, b| {
        (
            crate::contract::trigger_rank(&a.trigger),
            a.order,
            a.instance_id.as_str(),
            a.member.as_str(),
        )
            .cmp(&(
                crate::contract::trigger_rank(&b.trigger),
                b.order,
                b.instance_id.as_str(),
                b.member.as_str(),
            ))
    });
    for action in &mut actions {
        action.hooks = hooks
            .iter()
            .filter(|hook| hook.instance_id == action.instance_id)
            .cloned()
            .collect();
    }

    let install_root_text = install_root.to_string_lossy().to_string();
    let plan_id = compute_plan_id(
        Some(&contract.digest),
        &install_root_text,
        revision,
        &state_sha256,
        "install",
        &platform,
    )?;
    let mut plan = Plan {
        spec: PLAN_SPEC.to_string(),
        kind: "plan".to_string(),
        command: "install".to_string(),
        plan_id,
        derived_from_created_at: Some(contract.created_at.clone()),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        contract: Some(ContractRef {
            sha256: contract_sha256.to_string(),
            digest: contract.digest.clone(),
        }),
        deployment_id: Some(contract.deployment_id.clone()),
        media: Some(media),
        target: None,
        source_operate_id: None,
        install_root: install_root_text,
        platform,
        preconditions: Preconditions {
            state_revision: revision,
            state_sha256,
            paths: paths.into_values().collect(),
        },
        actions,
        environment_bindings,
        hooks,
        notices: Vec::new(),
        plan_digest: String::new(),
    };
    plan.recompute_digest()?;
    plan.validate()?;
    Ok(plan)
}

/// 从已验证介质派生 install 计划；这是 plan/apply/deploy 的唯一派生入口。
pub fn derive_install(
    verified: &crate::trustgate::VerifiedMedia,
    install_root: &Path,
    db: &StateDb,
    overrides: &BTreeMap<String, String>,
) -> Result<Plan> {
    crate::pathguard::reject_symlink_root(install_root)?;
    let contract = verified.require_contract()?;
    let media = MediaRef {
        kind: verified.kind().as_str().to_string(),
        deployment_id: Some(verified.deployment_key().to_string()),
        sha256: verified.media_sha256().map(str::to_string),
        file: verified
            .input()
            .file_name()
            .map(|name| name.to_string_lossy().to_string()),
    };
    // 冻结基线要求的目标兼容、前置项、依赖与环境绑定检查必须在派生计划时完成，
    // 且只读；失败时 apply/install 尚未创建状态目录、锁或 history。
    if db.dir.join("environments.json").is_file() {
        crate::index::read_environments_catalog(&db.dir)?;
    }
    let state = db.load()?;
    let facts = crate::preflight::verify(contract, verified.root(), &state)?;
    let mut bindings = environment_bindings(verified.root())?;
    if let Some(items) = bindings.as_object_mut() {
        for (id, binding) in items {
            if let Some(version) = facts.detected_versions.get(id) {
                binding["detected_version"] = json!(version);
            }
        }
    }
    build_install(
        contract,
        verified.contract_sha256()?,
        media,
        install_root,
        db,
        overrides,
        &facts,
        bindings,
    )
}

/// 通过 TrustGate 读取介质并生成 install 计划；`out` 为 None 时不落盘。
pub fn run_plan(
    input: &Path,
    install_root: &Path,
    out: Option<&Path>,
    overrides: &BTreeMap<String, String>,
) -> Result<Plan> {
    crate::pathguard::reject_root_install(install_root)?;
    let gate = crate::trustgate::TrustGate::from_env()?;
    let verified = gate.open(input)?;
    let db = crate::state::StateDb::at(install_root);
    let plan = db.consistent_read(|| {
        crate::ownership::validate_state_storage(&db)?;
        let pending = crate::transaction::pending_operations(&db)?;
        if !pending.is_empty() {
            return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                "存在未完成操作，不能生成安装计划: {}",
                pending.join(", ")
            ));
        }
        derive_install(&verified, install_root, &db, overrides)
    })?;
    if let Some(out) = out {
        let value: Value = serde_json::from_str(&plan.to_canonical_json()?)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("计划序列化失败: {}", e)))?;
        crate::action::write_json_atomic(out, &value)?;
    }
    Ok(plan)
}

/// 按执行闭包投影 `environment_bindings`。
///
/// - `scope=None`：全量部署/安装，返回计划中的全部绑定；
/// - `scope=Some(target)`：只返回目标实例及其 action 依赖闭包所引用的绑定。
///
/// 派生、执行、候选比较与元数据重算必须共用本函数，避免单实例安装泄漏
/// 未安装实例的 system binding。
pub fn scoped_environment_bindings(plan: &Plan, scope: Option<&str>) -> Value {
    let Some(all) = plan.environment_bindings.as_object() else {
        return json!({});
    };
    let Some(scope) = scope else {
        return plan.environment_bindings.clone();
    };
    let mut wanted: BTreeSet<String> = BTreeSet::new();
    let mut visited: BTreeSet<String> = BTreeSet::new();
    let mut stack = vec![scope.to_string()];
    while let Some(instance_id) = stack.pop() {
        if !visited.insert(instance_id.clone()) {
            continue;
        }
        let Some(action) = plan
            .actions
            .iter()
            .find(|action| action.instance_id == instance_id)
        else {
            continue;
        };
        for dependency in action.dependencies.keys() {
            if all.contains_key(dependency) {
                wanted.insert(dependency.clone());
            }
            if plan
                .actions
                .iter()
                .any(|candidate| &candidate.instance_id == dependency)
            {
                stack.push(dependency.clone());
            }
        }
    }
    let mut projected = serde_json::Map::new();
    for id in wanted {
        if let Some(value) = all.get(&id) {
            projected.insert(id, value.clone());
        }
    }
    Value::Object(projected)
}

/// plan.v4 的 `environment_bindings` 投影：lock 的绑定数组按 instance_id 组成对象。
pub(crate) fn environment_bindings(media_root: &Path) -> Result<Value> {
    let lock = media_root.join("xp_lock.json");
    if !lock.is_file() {
        return Ok(json!({}));
    }
    let value: Value =
        crate::json_io::read_strict_json_for(&lock, "E_PLAN_INVALID", "plan")?;
    let mut bindings: BTreeMap<String, Value> = BTreeMap::new();
    match value.get("environment_bindings") {
        Some(Value::Array(items)) => {
            for item in items {
                if let Some(id) = item["instance_id"].as_str() {
                    bindings.insert(id.to_string(), item.clone());
                }
            }
        }
        None | Some(Value::Null) => {}
        Some(_) => return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", "lock environment_bindings 必须是数组（零兼容）".to_string()),
    }
    Ok(json!(bindings))
}

/// `only` 为 Some 时只派生这些实例（remove 的 target 闭包），用于计划投影。
pub fn build_remove_for(
    install_root: &Path,
    db: &StateDb,
    only: Option<&BTreeSet<String>>,
    purge_conffiles: bool,
    target: Option<&str>,
) -> Result<Plan> {
    crate::pathguard::reject_symlink_root(install_root)?;
    let state = db.load()?;
    let ownership_index = crate::ownership::load_or_rebuild(db, &state)?;
    crate::ownership::validate_index_against_state(db, &state, &ownership_index)?;
    let revision = db.revision()?;
    let state_sha256 = db.state_sha256()?;
    let platform = current_platform()?;
    let mut actions = Vec::new();
    let mut paths: BTreeMap<String, PreconditionPath> = BTreeMap::new();
    for (instance_id, info) in &state.packages {
        if only.is_some_and(|only| !only.contains(instance_id)) {
            continue;
        }
        let ledger = db.files_db(instance_id)?;
        let logical_prefix = ledger["logical_prefix"]
            .as_str()
            .or_else(|| ledger["prefix"].as_str())
            .unwrap_or("/")
            .to_string();
        let prefix = physical_prefix(install_root, &logical_prefix)?
            .to_string_lossy()
            .to_string();
        let conffiles_set: BTreeSet<String> = ledger["conffiles"]
            .as_object()
            .map(|object| object.keys().cloned().collect())
            .or_else(|| {
                ledger["conffiles"].as_array().map(|array| {
                    array
                        .iter()
                        .filter_map(|value| value.as_str().map(str::to_string))
                        .collect()
                })
            })
            .unwrap_or_default();
        let mut action_paths: BTreeMap<String, PreconditionPath> = BTreeMap::new();
        let mut remove = Vec::new();
        for relative in ledger["files"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, _)| key)
        {
            if conffiles_set.contains(relative) && !purge_conffiles {
                continue;
            }
            let physical = physical_path(install_root, &logical_prefix, relative)?
                .to_string_lossy()
                .to_string();
            action_paths.insert(physical.clone(), precondition_for(&physical)?);
            remove.push(physical);
        }
        for relative in ledger["links"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, _)| key)
        {
            let physical = physical_path(install_root, &logical_prefix, relative)?
                .to_string_lossy()
                .to_string();
            action_paths.insert(physical.clone(), precondition_for(&physical)?);
            remove.push(physical);
        }
        let mut conffiles = Vec::new();
        for relative in &conffiles_set {
            let physical = physical_path(install_root, &logical_prefix, relative)?
                .to_string_lossy()
                .to_string();
            action_paths.insert(physical.clone(), precondition_for(&physical)?);
            conffiles.push(PlanConffile {
                physical,
                action: if purge_conffiles {
                    "purge".to_string()
                } else {
                    "keep".to_string()
                },
                new: None,
            });
        }
        for (path, observation) in &action_paths {
            paths.insert(path.clone(), observation.clone());
        }
        remove.sort();
        actions.push(Action {
            instance_id: instance_id.clone(),
            name: info.name.clone(),
            version: info.version.clone(),
            build_id: info.build_id.clone(),
            build_environment_sha256: None,
            action: "remove".to_string(),
            reason: "explicit".to_string(),
            strategy: info.strategy.clone(),
            logical_prefix,
            physical_prefix: prefix,
            install_fingerprint: None,
            preconditions: ActionPreconditions {
                instance_present: true,
                instance_state_sha256: instance_state_sha256(&state, instance_id)?,
                paths: action_paths.into_values().collect(),
            },
            dependencies: remove_dependencies(info),
            entries: Vec::new(),
            directories: Vec::new(),
            remove,
            keep: Vec::new(),
            conffiles,
            hooks: Vec::new(),
        });
    }
    actions.sort_by(|a, b| a.instance_id.cmp(&b.instance_id));
    let install_root_text = install_root.to_string_lossy().to_string();
    let plan_id = compute_plan_id(
        None,
        &install_root_text,
        revision,
        &state_sha256,
        "remove",
        &platform,
    )?;
    let mut plan = Plan {
        spec: PLAN_SPEC.to_string(),
        kind: "plan".to_string(),
        command: "remove".to_string(),
        plan_id,
        derived_from_created_at: None,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        contract: None,
        deployment_id: None,
        media: None,
        target: target.map(str::to_string),
        source_operate_id: None,
        install_root: install_root_text,
        platform,
        preconditions: Preconditions {
            state_revision: revision,
            state_sha256,
            paths: paths.into_values().collect(),
        },
        actions,
        environment_bindings: json!({}),
        hooks: Vec::new(),
        notices: Vec::new(),
        plan_digest: String::new(),
    };
    plan.recompute_digest()?;
    plan.validate()?;
    Ok(plan)
}

/// 宿主平台投影；只接受 amd64/arm64 + glibc Linux。
pub fn current_platform() -> Result<Platform> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("不支持的宿主架构: {}", other)),
    };
    Ok(Platform {
        arch: arch.to_string(),
        os: "linux".to_string(),
        os_version: os_version().unwrap_or_else(|| "unknown".to_string()),
        libc: "glibc".to_string(),
        libc_min: None,
    })
}

fn os_version() -> Option<String> {
    let text = std::fs::read_to_string("/etc/os-release").ok()?;
    for line in text.lines() {
        let Some(value) = line.strip_prefix("VERSION_ID=") else {
            continue;
        };
        let value = value.trim().trim_matches('"').trim_matches('\'');
        if !value.is_empty() {
            return Some(value.to_string());
        }
    }
    None
}

/// plan_id 的确定性投影：contract/state/root/command/platform/media sequence。
pub(crate) fn compute_plan_id(
    contract_digest: Option<&str>,
    install_root: &str,
    revision: u64,
    state_sha256: &str,
    command: &str,
    platform: &Platform,
) -> Result<String> {
    let platform = serde_json::to_value(platform)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("platform 序列化失败: {}", e)))?;
    let value = json!({
        "contract_digest": contract_digest,
        "install_root": install_root,
        "state_revision": revision,
        "state_sha256": state_sha256,
        "command": command,
        "platform": platform,
    });
    Ok(xpkg::sha256_bytes(value.to_string().as_bytes()))
}

fn instance_state_sha256(state: &crate::state::State, instance_id: &str) -> Result<Option<String>> {
    state
        .packages
        .get(instance_id)
        .map(|info| {
            let text = serde_json::to_string(info)
                .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("实例状态序列化失败: {}", e)))?;
            Ok(xpkg::sha256_bytes(text.as_bytes()))
        })
        .transpose()
}

fn install_dependencies(
    instance_id: &str,
    facts: &crate::preflight::MediaFacts,
) -> BTreeMap<String, DependencyRef> {
    let mut out = BTreeMap::new();
    let empty = BTreeMap::new();
    let names = facts.dependencies.get(instance_id).unwrap_or(&empty);
    let ranges = facts.ranges.get(instance_id).unwrap_or(&empty);
    for (name, target) in names {
        out.entry(target.clone()).or_insert_with(|| DependencyRef {
            name: name.clone(),
            range: ranges.get(name).cloned().unwrap_or_default(),
        });
    }
    out
}

fn remove_dependencies(info: &crate::state::PkgInfo) -> BTreeMap<String, DependencyRef> {
    info.dependencies
        .iter()
        .map(|(target, dependency)| {
            (
                target.clone(),
                DependencyRef {
                    name: dependency.name.clone(),
                    range: dependency.range.clone(),
                },
            )
        })
        .collect()
}

/// 观测路径的结构化投影；不支持的观测（fifo/socket 等）必须显式失败。
pub fn precondition_for(path: &str) -> Result<PreconditionPath> {
    let (kind, expected) = inspect_path(path)?;
    Ok(PreconditionPath {
        path: path.to_string(),
        kind,
        expected,
    })
}

pub(crate) fn optional_metadata(path: &Path) -> Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        // NotFound 与 NotADirectory（父组件为非目录文件，目标本身不可能存在）
        // 均证明目标缺失；权限/I/O 等其他错误必须保留为显式失败。
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(xpkg::XpkgError::new_categorized("E_PLAN_INVALID", "plan", format!(
            "无法观测路径 {}: {}",
            path.display(),
            error
        ))),
    }
}

pub(crate) fn inspect_path(path: &str) -> Result<(String, String)> {
    let path = Path::new(path);
    match optional_metadata(path)? {
        None => Ok(("absent".to_string(), "absent".to_string())),
        Some(meta) if meta.file_type().is_symlink() => {
            let target = std::fs::read_link(path)
                .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("无法读取链接 {}: {}", path.display(), e)))?
                .to_string_lossy()
                .to_string();
            if target.is_empty() {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("链接目标为空: {}", path.display()));
            }
            Ok(("link".to_string(), target))
        }
        Some(meta) if meta.is_dir() => Ok(("dir".to_string(), "dir".to_string())),
        Some(meta) if meta.is_file() => Ok((
            "file".to_string(),
            xpkg::sha256_file(path)
                .map_err(|e| xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("无法读取 {}: {}", path.display(), e)))?,
        )),
        Some(_) => crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
            "precondition 不支持的文件类型（仅 file/dir/link/absent）: {}",
            path.display()
        )),
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Drift {
    pub prefix_changed: bool,
    pub files_changed: bool,
}

/// 已安装文件账与本机实际状态对比：缺失、内容变化、权限变化或链接被替换。
pub fn local_drift(
    db: &StateDb,
    install_root: &Path,
    package: &crate::contract::PackageSpec,
    contract: &Contract,
) -> Result<Drift> {
    let ledger = db.files_db(&package.instance_id)?;
    let recorded_prefix = ledger["logical_prefix"].as_str().unwrap_or("/").to_string();
    let prefix_changed = recorded_prefix != package.logical_prefix;
    let _conffiles: BTreeSet<&str> = ledger["conffiles"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(path, _)| path.as_str())
        .collect();
    let recorded_files = ledger["files"].as_object().cloned().unwrap_or_default();
    let recorded_links = ledger["links"].as_object().cloned().unwrap_or_default();
    let mut files_changed = false;
    for entry in contract
        .entries
        .iter()
        .filter(|entry| entry.instance_id == package.instance_id)
    {
        let physical = physical_path(install_root, &package.logical_prefix, &entry.path)?;
        let observed = observe(&physical.to_string_lossy())?;
        let expected = if entry.kind == "link" {
            recorded_links
                .get(&entry.path)
                .and_then(Value::as_str)
                .map(|target| format!("link:{}", target))
                .unwrap_or_else(|| format!("link:{}", entry.target.clone().unwrap_or_default()))
        } else {
            recorded_files
                .get(&entry.path)
                .and_then(|meta| meta["sha256"].as_str())
                .map(|hash| format!("sha256:{}", hash))
                .unwrap_or_else(|| {
                    format!("sha256:{}", entry.sha256_final.clone().unwrap_or_default())
                })
        };
        // D-UR-09：conffile 与普通受管文件同样检查实际内容/类型/属性漂移。
        if observed != expected {
            return Ok(Drift {
                prefix_changed,
                files_changed: true,
            });
        }
        if let Some(meta) = recorded_files.get(&entry.path) {
            use std::os::unix::fs::MetadataExt;
            let actual = std::fs::symlink_metadata(&physical).ok();
            if let Some(recorded_mode) = meta["mode"].as_u64() {
                let actual_mode = actual
                    .as_ref()
                    .map(|meta| {
                        use std::os::unix::fs::PermissionsExt;
                        (meta.permissions().mode() & 0o7777) as u64
                    })
                    .unwrap_or(u64::MAX);
                if actual_mode != recorded_mode {
                    files_changed = true;
                }
            }
            if let Some(actual) = actual.as_ref() {
                if let Some(recorded_uid) = meta["uid"].as_u64() {
                    if actual.uid() as u64 != recorded_uid {
                        files_changed = true;
                    }
                }
                if let Some(recorded_gid) = meta["gid"].as_u64() {
                    if actual.gid() as u64 != recorded_gid {
                        files_changed = true;
                    }
                }
            }
        }
    }
    let expected_entries: BTreeSet<&str> = contract
        .entries
        .iter()
        .filter(|entry| entry.instance_id == package.instance_id)
        .map(|entry| entry.path.as_str())
        .collect();
    for relative in recorded_files
        .keys()
        .chain(recorded_links.keys())
    {
        if expected_entries.contains(relative.as_str()) {
            continue;
        }
        if let Ok(physical) = physical_path(install_root, &package.logical_prefix, relative) {
            if std::fs::symlink_metadata(&physical).is_ok() {
                files_changed = true;
            }
        }
    }
    for directory in ledger["directories"].as_array().into_iter().flatten() {
        let Some(relative) = directory["path"].as_str() else {
            continue;
        };
        let physical = if relative == "/" {
            physical_prefix(install_root, &package.logical_prefix)?
        } else {
            physical_path(install_root, &package.logical_prefix, relative)?
        };
        if !physical.is_dir() {
            files_changed = true;
            continue;
        }
        let actual = std::fs::symlink_metadata(&physical).ok();
        if let Some(meta) = actual.as_ref() {
            use std::os::unix::fs::MetadataExt;
            if let Some(recorded_mode) = directory["mode"].as_u64() {
                let actual_mode = {
                    use std::os::unix::fs::PermissionsExt;
                    (meta.permissions().mode() & 0o7777) as u64
                };
                if actual_mode != recorded_mode {
                    files_changed = true;
                }
            }
            if let Some(recorded_uid) = directory["uid"].as_u64() {
                if meta.uid() as u64 != recorded_uid {
                    files_changed = true;
                }
            }
            if let Some(recorded_gid) = directory["gid"].as_u64() {
                if meta.gid() as u64 != recorded_gid {
                    files_changed = true;
                }
            }
        }
    }
    Ok(Drift {
        prefix_changed,
        files_changed,
    })
}

fn decide_action(
    version: &str,
    sha: &str,
    build_id: &str,
    strategy: &str,
    info: Option<&crate::state::PkgInfo>,
    drift: &Drift,
    dependency_changed: bool,
) -> (&'static str, &'static str) {
    let Some(info) = info else {
        return ("install", "new");
    };
    let new_version = xpkg::parse_version(version).ok();
    let old_version = xpkg::parse_version(&info.version).ok();
    match (new_version, old_version) {
        (Some(new), Some(old)) if new > old => ("upgrade", "version"),
        (Some(new), Some(old)) if new < old => ("downgrade", "version"),
        _ => {
            if info.build_id != build_id || info.sha256.as_deref() != Some(sha) {
                return ("reinstall", "content");
            }
            if info.strategy != strategy {
                return ("reinstall", "strategy");
            }
            if dependency_changed {
                return ("reinstall", "dependency");
            }
            if drift.prefix_changed {
                return ("reinstall", "layout");
            }
            if drift.files_changed {
                return ("reinstall", "integrity");
            }
            ("skip", "explicit")
        }
    }
}

/// 升级/降级不得破坏仍安装的依赖方版本范围。
fn check_installed_dependents(actions: &[Action], state: &crate::state::State) -> Result<()> {
    for action in actions {
        if action.action == "skip" {
            continue;
        }
        for (other_id, info) in &state.packages {
            if other_id == &action.instance_id {
                continue;
            }
            // 同一计划中同步升级/重装的依赖方按新版本校验，不按旧状态误报冲突。
            if actions
                .iter()
                .any(|other| &other.instance_id == other_id && other.action != "skip")
            {
                continue;
            }
            for (target, dependency) in &info.dependencies {
                if target != &action.instance_id {
                    continue;
                }
                let name = dependency.name.as_str();
                let range = dependency.range.as_str();
                if !range.trim().is_empty() && !xpkg::version_satisfies(&action.version, range) {
                    return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                        "升级 {} 到 {} 会破坏已安装包的依赖范围: {} 需要 {} {}",
                        action.instance_id, action.version, other_id, name, range
                    ));
                }
            }
        }
    }
    Ok(())
}

/// 安装前路径预检：IOD-002/004/006/007 下以 install_root 现状为基准，
/// 受管对象差异覆盖并备份；负责人 2026-12-21 边界决策下，首次 install 遇到
/// 未记账既有普通文件/目录直接覆盖并接管（执行阶段 warning），仅拒绝不安全类型
/// 变化与受管目录破坏。
fn check_file_conflicts(
    _install_root: &Path,
    actions: &[Action],
    state: &crate::state::State,
    db: &StateDb,
) -> Result<()> {
    let index = crate::ownership::load_or_rebuild(db, state)?;
    for action in actions {
        if action.action == "skip" {
            continue;
        }
        // dpkg 自己负责 deb 载荷的文件所有权与冲突检查。
        if action.strategy == "deb" {
            continue;
        }
        // 策略切换会先按旧账本/旧管理器移除旧载荷，再写入新策略。
        if state
            .packages
            .get(&action.instance_id)
            .is_some_and(|info| info.strategy != action.strategy)
        {
            continue;
        }
        for directory in action
            .directories
            .iter()
            .map(|directory| {
                (
                    directory.physical.as_str(),
                    directory.mode,
                    directory.uid,
                    directory.gid,
                )
            })
            .chain(
                action
                    .entries
                    .iter()
                    .filter(|entry| entry.kind == "dir")
                    .map(|entry| (entry.physical.as_str(), entry.mode, entry.uid, entry.gid)),
            )
        {
            let (path, _mode, _uid, _gid) = directory;
            if path == action.physical_prefix {
                continue;
            }
            let Some(metadata) = optional_metadata(Path::new(path))? else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                // 符号链接父目录逃逸由执行阶段 PathGuard 确定性拒绝；计划阶段
                // 保持只读观测（与 INS-074/外部计划既有语义一致）。
                continue;
            }
            // 受管普通文件/链接→目录按 IOD-006-R7 备份后覆盖；未记账既有对象
            // 按负责人 2026-12-21 边界决策直接覆盖并接管（执行阶段 warning）。
        }
        for entry in &action.entries {
            if entry.kind == "dir" {
                continue;
            }
            let Some(metadata) = optional_metadata(Path::new(&entry.physical))? else {
                continue;
            };
            if metadata.file_type().is_symlink() {
                // 目标自身为链接不跟随；执行阶段校验旧链接目标是否安全后覆盖。
                continue;
            }
            if metadata.is_dir() {
                if entry.kind == "file" || entry.kind == "link" {
                    let managed = crate::ownership::entry(&index, &entry.physical)
                        .and_then(|existing| existing.get("owners"))
                        .and_then(Value::as_array)
                        .is_some_and(|owners| !owners.is_empty());
                    if !managed {
                        // 负责人 2026-12-21 边界决策：首次 install 遇到未记账既有
                        // 目录直接覆盖并接管（执行阶段输出 warning），不做计划期拒绝。
                        continue;
                    }
                    let existing = crate::ownership::entry(&index, &entry.physical)
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    if existing["kind"].as_str() != Some("dir") {
                        return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                            "目录冲突: {} 不是 XPN 管理的目录，拒绝替换",
                            entry.physical
                        ));
                    }
                    let owners = existing["owners"].as_array().map(Vec::len).unwrap_or(0);
                    if owners > 1 {
                        return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                            "目录冲突: {} 由多个软件包共享，拒绝替换为 {}",
                            entry.physical, entry.kind
                        ));
                    }
                    let mut iterator = std::fs::read_dir(&entry.physical).map_err(|e| {
                        xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("无法读取目录 {}: {}", entry.physical, e))
                    })?;
                    if iterator.next().is_some() && action.remove.is_empty() {
                        return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                            "目录冲突: {} 非空，拒绝替换为 {}",
                            entry.physical, entry.kind
                        ));
                    }
                }
                continue;
            }
            if !metadata.is_file() {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "路径冲突: {} 已存在不支持的文件类型，拒绝覆盖",
                    entry.physical
                ));
            }
            // 受管普通文件按 IOD-002/006-R4 比较后覆盖；未记账既有文件按负责人
            // 2026-12-21 边界决策直接覆盖并接管（执行阶段 warning，不备份）。
        }
    }
    Ok(())
}

fn removal_sets(
    install_root: &Path,
    logical_prefix: &str,
    instance_id: &str,
    db: &StateDb,
    new_paths: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let ledger = db.files_db(instance_id)?;
    let has_ledger = db
        .require_files_db(instance_id)
        .map(|value| value["operation_id"].as_str() != Some("absent"))
        .unwrap_or(false);
    let recorded_prefix = if has_ledger {
        ledger["logical_prefix"].as_str().unwrap_or("/").to_string()
    } else {
        logical_prefix.to_string()
    };
    let layout_changed = recorded_prefix != logical_prefix;
    let files = ledger["files"].as_object().into_iter().flatten().map(|(path, _)| path);
    let links = ledger["links"].as_object().into_iter().flatten().map(|(path, _)| path);
    let mut remove = Vec::new();
    // D-UR-04/05：布局变化或内容被修改的旧受管文件不再保留，统一移除以对账
    // Desired；keep 恒为空（冻结 Schema 字段仅作兼容占位）。
    for relative in files.chain(links) {
        if !layout_changed && new_paths.contains(relative) {
            continue;
        }
        let physical = physical_path(install_root, &recorded_prefix, relative)?;
        remove.push(physical.to_string_lossy().to_string());
    }
    remove.sort();
    Ok(remove)
}

fn conffile_decisions(
    install_root: &Path,
    logical_prefix: &str,
    instance_id: &str,
    contract: &Contract,
    _db: &StateDb,
) -> Result<Vec<PlanConffile>> {
    let mut out = Vec::new();
    for conffile in &contract.conffiles {
        let relative = &conffile.path;
        if conffile.instance_id != instance_id
            || !contract
                .entries
                .iter()
                .any(|entry| entry.instance_id == instance_id && &entry.path == relative)
        {
            continue;
        }
        let physical = physical_path(install_root, logical_prefix, relative)?;
        // D-UR-04/05：用户修改不构成保留理由，conffile 始终按包目标内容写回。
        out.push(PlanConffile {
            physical: physical.to_string_lossy().to_string(),
            action: "replace".to_string(),
            new: None,
        });
    }
    Ok(out)
}

fn plan_hooks(
    contract: &Contract,
    package: &crate::contract::PackageSpec,
    prefix: &str,
    install_root: &Path,
    action: &str,
    old_version: Option<&str>,
) -> Result<Vec<PlanHook>> {
    let mut out = Vec::new();
    for hook in contract
        .hooks
        .iter()
        .filter(|hook| hook.instance_id == package.instance_id)
    {
        let cwd = match hook.cwd.as_str() {
            "instance_root" => prefix.to_string(),
            "install_root" => install_root.to_string_lossy().to_string(),
            other if other.starts_with("fixed:") => other[6..].to_string(),
            other => {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!("未知 hook cwd: {}", other));
            }
        };
        let mut env = hook.env.clone();
        env.set.insert("XPN_NAME".into(), package.name.clone());
        env.set
            .insert("XPN_VERSION".into(), package.version.clone());
        env.set.insert(
            "XPN_VERSION_OLD".into(),
            old_version.unwrap_or("").to_string(),
        );
        env.set.insert("XPN_PREFIX".into(), prefix.to_string());
        env.set.insert("XPN_ACTION".into(), hook_action(action));
        out.push(PlanHook {
            trigger: hook.trigger.clone(),
            instance_id: hook.instance_id.clone(),
            member: hook.member.clone(),
            sha256: hook.sha256.clone(),
            timeout: hook.timeout,
            failure: hook.failure.clone(),
            cwd,
            env,
            purity: hook.purity.clone(),
            outputs: hook.outputs.clone(),
            order: hook.order,
            idempotent: hook.idempotent,
            exclusive: hook.exclusive,
        });
    }
    Ok(out)
}

fn hook_action(action: &str) -> String {
    match action {
        "upgrade" | "downgrade" | "reinstall" => "upgrade",
        _ => "install",
    }
    .to_string()
}

/// D03/D04 公开目标指纹 `xpn-fingerprint-v1`：仅实例自身逻辑目标，跨
/// install/skip/upgrade/reinstall/downgrade 一致；不包含 action、本机漂移、
/// install_root、State revision、共享 Binding 聚合 expected_version 或时间字段。
fn install_fingerprint(
    package: &crate::contract::PackageSpec,
    strategy: &str,
    contract: &crate::contract::Contract,
    facts: &crate::preflight::MediaFacts,
) -> Result<String> {
    let build_config = facts
        .build_configs
        .get(&package.instance_id)
        .cloned()
        .unwrap_or_else(|| json!({}));
    let mut entries = Vec::new();
    for entry in contract
        .entries
        .iter()
        .filter(|entry| entry.instance_id == package.instance_id)
    {
        let (kind, sha256, target) = match entry.kind.as_str() {
            "file" => (
                "file",
                json!(entry.sha256_final.clone().ok_or_else(|| {
                    XpkgError::new_categorized("E_PLAN_INVALID", "plan", format!("指纹条目缺少文件摘要: {}", entry.path))
                })?),
                Value::Null,
            ),
            "link" | "symlink" => (
                "symlink",
                Value::Null,
                json!(entry.target.clone().ok_or_else(|| {
                    XpkgError::new_categorized("E_PLAN_INVALID", "plan", format!("指纹条目缺少链接目标: {}", entry.path))
                })?),
            ),
            other => {
                return crate::xpkg::err_categorized("E_PLAN_INVALID", "plan", format!(
                    "指纹不支持的条目类型 {}: {}",
                    other, entry.path
                ))
            }
        };
        entries.push(json!({
            "path": entry.path,
            "kind": kind,
            "mode": entry.mode,
            "uid": entry.uid,
            "gid": entry.gid,
            "sha256": sha256,
            "target": target,
        }));
    }
    entries.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));

    let mut directories = Vec::new();
    for directory in contract
        .directories
        .iter()
        .filter(|directory| directory.instance_id == package.instance_id)
    {
        directories.push(json!({
            "path": if directory.path.is_empty() { "/" } else { directory.path.as_str() },
            "mode": directory.mode,
            "uid": directory.uid,
            "gid": directory.gid,
        }));
    }
    directories.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));

    let mut hooks = Vec::new();
    for hook in contract
        .hooks
        .iter()
        .filter(|hook| hook.instance_id == package.instance_id)
    {
        let mut value = serde_json::to_value(hook)
            .map_err(|error| XpkgError::io_categorized("E_PLAN_INVALID", "plan", &error, format!("指纹 hook 序列化失败: {}", error)))?;
        if let Some(object) = value.as_object_mut() {
            object.remove("instance_id");
        }
        hooks.push(value);
    }
    hooks.sort_by(|left, right| {
        let key = |hook: &Value| {
            (
                hook["order"].as_u64().unwrap_or(0),
                hook["trigger"].as_str().unwrap_or("").to_string(),
                hook["member"].as_str().unwrap_or("").to_string(),
                serde_json::to_string(hook).unwrap_or_default(),
            )
        };
        key(left).cmp(&key(right))
    });

    let mut conffiles = Vec::new();
    for conffile in contract
        .conffiles
        .iter()
        .filter(|conffile| conffile.instance_id == package.instance_id)
    {
        conffiles.push(json!({ "path": conffile.path }));
    }
    conffiles.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));

    let empty = BTreeMap::new();
    let names = facts.dependencies.get(&package.instance_id).unwrap_or(&empty);
    let ranges = facts.ranges.get(&package.instance_id).unwrap_or(&empty);
    let mut dependencies = Vec::new();
    for (name, target) in names {
        let raw = ranges.get(name).cloned().unwrap_or_default();
        let range = if (target.starts_with("system:") || target.contains("/system:"))
            && facts.named_environments.contains(target)
        {
            raw.trim().to_string()
        } else {
            crate::range::normalize_range(&raw).map_err(|error| {
                XpkgError::new_categorized("E_PLAN_INVALID", "plan", format!(
                    "实例 {} 依赖 {} 的 range 非法: {}",
                    package.instance_id, name, error
                ))
            })?
        };
        dependencies.push(json!({
            "target_instance_id": target,
            "name": name,
            "range": range,
        }));
    }
    dependencies.sort_by(|left, right| {
        (
            left["target_instance_id"].as_str(),
            left["name"].as_str(),
            left["range"].as_str(),
        )
            .cmp(&(
                right["target_instance_id"].as_str(),
                right["name"].as_str(),
                right["range"].as_str(),
            ))
    });

    let mut preimage = json!({
        "algorithm": "xpn-fingerprint-v1",
        "instance_id": package.instance_id,
        "version": package.version,
        "build_id": package.build_id,
        "build_config": build_config,
        "sha256": package.sha256,
        "strategy": strategy,
        "logical_prefix": package.logical_prefix,
        "entries": entries,
        "directories": directories,
        "hooks": hooks,
        "conffiles": conffiles,
        "dependencies": dependencies,
    });
    if let Some(build_environment) = &package.build_environment_sha256 {
        if let Some(object) = preimage.as_object_mut() {
            object.insert(
                "build_environment_sha256".to_string(),
                json!(build_environment),
            );
        }
    }
    let canonical = serde_json::to_string(&preimage)
        .map_err(|error| XpkgError::io_categorized("E_PLAN_INVALID", "plan", &error, format!("指纹 preimage 序列化失败: {}", error)))?;
    Ok(xpkg::sha256_bytes(canonical.as_bytes()))
}

/// 计划内条目与本机实际状态是否不一致（conffile 允许用户修改）。
pub fn plan_entry_drift_debug(db: &StateDb, action: &Action) -> bool {
    let ledger = db
        .files_db(&action.instance_id)
        .unwrap_or_else(|_| json!({}));
    let files = ledger["files"].as_object().cloned().unwrap_or_default();
    let links = ledger["links"].as_object().cloned().unwrap_or_default();
    let conffiles: BTreeSet<&str> = action
        .conffiles
        .iter()
        .map(|item| item.physical.as_str())
        .collect();
    for entry in &action.entries {
        if conffiles.contains(entry.physical.as_str()) {
            continue;
        }
        let observed = observe(&entry.physical).unwrap_or_default();
        let expected = if entry.kind == "link" {
            links
                .get(&entry.path)
                .and_then(Value::as_str)
                .map(|target| format!("link:{}", target))
                .unwrap_or_else(|| format!("link:{}", entry.target.clone().unwrap_or_default()))
        } else {
            files
                .get(&entry.path)
                .and_then(|meta| meta["sha256"].as_str())
                .map(|hash| format!("sha256:{}", hash))
                .unwrap_or_else(|| {
                    format!("sha256:{}", entry.sha256_final.clone().unwrap_or_default())
                })
        };
        if observed != expected {
            return true;
        }
    }
    false
}

pub fn observe(path: &str) -> Result<String> {
    let path = Path::new(path);
    match optional_metadata(path)? {
        None => Ok("absent".to_string()),
        Some(meta) if meta.file_type().is_symlink() => {
            let target = std::fs::read_link(path)
                .map_err(|e| {
                    xpkg::XpkgError::io_categorized("E_PLAN_INVALID", "plan", &e, format!("无法读取链接 {}: {}", path.display(), e))
                })?
                .to_string_lossy()
                .to_string();
            Ok(format!("link:{}", target))
        }
        Some(meta) if meta.is_dir() => Ok("dir".to_string()),
        Some(meta) if meta.is_file() => {
            xpkg::sha256_file(path).map(|sha| format!("sha256:{}", sha))
        }
        Some(_) => Ok("other".to_string()),
    }
}

/// O2-02：统一的外部 Plan 读取请求（apply/install/stage 共用同一读取与比较策略）。
#[derive(Debug, Clone)]
pub struct ValidatedPlanRequest {
    pub path: PathBuf,
    pub plan: Plan,
}

impl ValidatedPlanRequest {
    pub fn load(path: &Path) -> Result<Self> {
        let plan = Plan::load_validated(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            plan,
        })
    }

    pub fn compare(
        &self,
        derived: &Plan,
        policy: PlanComparisonPolicy,
    ) -> std::result::Result<(), PlanComparisonError> {
        compare_plans(&self.plan, derived, policy)
    }
}

/// O2-02：计划比较策略（apply/install/stage 共用）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlanComparisonPolicy {
    /// 完整比较（含 preconditions.paths 与 plan_digest）。
    Full,
    /// 锁后/恢复后二次比较：忽略目录创建后允许变化的 preconditions.paths 与 plan_digest。
    IgnorePreconditionPaths,
}

impl PlanComparisonPolicy {
    fn include_paths(self) -> bool {
        matches!(self, PlanComparisonPolicy::Full)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanComparisonError {
    pub field: String,
    pub detail: Option<String>,
}

impl PlanComparisonError {
    fn field(field: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            detail: None,
        }
    }

    fn detail(field: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            detail: Some(detail.into()),
        }
    }
}

impl std::fmt::Display for PlanComparisonError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.detail {
            Some(detail) => write!(formatter, "{}: {}", self.field, detail),
            None => write!(formatter, "{}", self.field),
        }
    }
}

pub fn action_matches_policy(left: &Action, right: &Action, include_paths: bool) -> bool {
    if include_paths {
        return left == right;
    }
    left.instance_id == right.instance_id
        && left.name == right.name
        && left.version == right.version
        && left.build_id == right.build_id
        && left.build_environment_sha256 == right.build_environment_sha256
        && left.action == right.action
        && left.reason == right.reason
        && left.strategy == right.strategy
        && left.logical_prefix == right.logical_prefix
        && left.physical_prefix == right.physical_prefix
        && left.install_fingerprint == right.install_fingerprint
        && left.preconditions.instance_present == right.preconditions.instance_present
        && left.preconditions.instance_state_sha256 == right.preconditions.instance_state_sha256
        && left.dependencies == right.dependencies
        && left.entries == right.entries
        && left.directories == right.directories
        && left.remove == right.remove
        && left.keep == right.keep
        && left.conffiles == right.conffiles
        && left.hooks == right.hooks
}

pub fn action_identity_matches(left: &Action, right: &Action) -> bool {
    left.instance_id == right.instance_id
        && left.name == right.name
        && left.version == right.version
        && left.build_id == right.build_id
        && left.strategy == right.strategy
        && left.logical_prefix == right.logical_prefix
        && left.physical_prefix == right.physical_prefix
        && left.install_fingerprint == right.install_fingerprint
        && left.entries == right.entries
        && left.directories == right.directories
        && left.remove == right.remove
        && left.keep == right.keep
        && left.conffiles == right.conffiles
        && left.dependencies == right.dependencies
        && left.hooks == right.hooks
}

pub fn action_target_matches(left: &Action, right: &Action) -> bool {
    if left.instance_id != right.instance_id
        || left.name != right.name
        || left.version != right.version
        || left.build_id != right.build_id
        || left.strategy != right.strategy
        || left.logical_prefix != right.logical_prefix
        || left.physical_prefix != right.physical_prefix
    {
        return false;
    }
    if right.action == "skip" || left.action == "skip" {
        return true;
    }
    action_identity_matches(left, right)
}

fn action_diff(left: &Action, right: &Action) -> &'static str {
    if left.instance_id != right.instance_id {
        return "instance_id";
    }
    if left.name != right.name {
        return "name";
    }
    if left.action != right.action {
        return "action";
    }
    if left.reason != right.reason {
        return "reason";
    }
    if left.version != right.version || left.build_id != right.build_id {
        return "version/build_id";
    }
    if left.strategy != right.strategy {
        return "strategy";
    }
    if left.preconditions != right.preconditions {
        return "preconditions";
    }
    if left.dependencies != right.dependencies {
        return "dependencies";
    }
    if left.hooks != right.hooks {
        return "hooks";
    }
    if left.entries != right.entries {
        return "entries";
    }
    if left.directories != right.directories {
        return "directories";
    }
    if left.remove != right.remove {
        return "remove";
    }
    if left.keep != right.keep {
        return "keep";
    }
    if left.conffiles != right.conffiles {
        return "conffiles";
    }
    if left.install_fingerprint != right.install_fingerprint {
        return "install_fingerprint";
    }
    "其他字段"
}

/// 比较外部 Plan 与可信派生 Plan。apply/install/stage 共用同一接受集合与差异定位。
pub fn compare_plans(
    external: &Plan,
    derived: &Plan,
    policy: PlanComparisonPolicy,
) -> std::result::Result<(), PlanComparisonError> {
    let include_paths = policy.include_paths();
    if external.command != derived.command {
        return Err(PlanComparisonError::field("command"));
    }
    if external.plan_id != derived.plan_id {
        return Err(PlanComparisonError::field("plan_id"));
    }
    if external.tool_version != derived.tool_version {
        return Err(PlanComparisonError::field("tool_version"));
    }
    if external.platform != derived.platform {
        return Err(PlanComparisonError::field("platform"));
    }
    if external.notices != derived.notices {
        return Err(PlanComparisonError::field("notices"));
    }
    if external.install_root != derived.install_root {
        return Err(PlanComparisonError::field("install_root"));
    }
    if external.deployment_id != derived.deployment_id {
        return Err(PlanComparisonError::field("deployment_id"));
    }
    if external.contract != derived.contract {
        return Err(PlanComparisonError::field("contract"));
    }
    if external.target != derived.target {
        return Err(PlanComparisonError::field("target"));
    }
    if external.source_operate_id != derived.source_operate_id {
        return Err(PlanComparisonError::field("source_operate_id"));
    }
    if external.preconditions.state_revision != derived.preconditions.state_revision {
        return Err(PlanComparisonError::field("preconditions.state_revision"));
    }
    if external.preconditions.state_sha256 != derived.preconditions.state_sha256 {
        return Err(PlanComparisonError::field("preconditions.state_sha256"));
    }
    if include_paths && external.preconditions.paths != derived.preconditions.paths {
        return Err(PlanComparisonError::field("preconditions.paths"));
    }
    if external.environment_bindings != derived.environment_bindings {
        return Err(PlanComparisonError::field("environment_bindings"));
    }
    if external.actions.len() != derived.actions.len()
        || external
            .actions
            .iter()
            .zip(derived.actions.iter())
            .any(|(left, right)| !action_matches_policy(left, right, include_paths))
    {
        for (index, (left, right)) in external
            .actions
            .iter()
            .zip(derived.actions.iter())
            .enumerate()
        {
            if !action_matches_policy(left, right, include_paths) {
                return Err(PlanComparisonError::detail(
                    "actions[]",
                    format!(
                        "actions[{}] ({})：{}",
                        index,
                        left.instance_id,
                        action_diff(left, right)
                    ),
                ));
            }
        }
        return Err(PlanComparisonError::field("actions[] (长度或实例集合)"));
    }
    if external.hooks != derived.hooks {
        return Err(PlanComparisonError::field("hooks"));
    }
    if external.derived_from_created_at != derived.derived_from_created_at {
        return Err(PlanComparisonError::field("derived_from_created_at"));
    }
    if include_paths && external.plan_digest != derived.plan_digest {
        return Err(PlanComparisonError::field("plan_digest"));
    }
    if external.media != derived.media {
        return Err(PlanComparisonError::field("media"));
    }
    Ok(())
}

/// 单实例/恢复路径共享的 Plan 元数据比较（不比较 actions/preconditions/digest）。
pub fn compare_plan_metadata(
    external: &Plan,
    derived: &Plan,
) -> std::result::Result<(), PlanComparisonError> {
    for (name, left, right) in [
        ("command", external.command.as_str(), derived.command.as_str()),
        (
            "install_root",
            external.install_root.as_str(),
            derived.install_root.as_str(),
        ),
        (
            "deployment_id",
            external.deployment_id.as_deref().unwrap_or(""),
            derived.deployment_id.as_deref().unwrap_or(""),
        ),
        (
            "tool_version",
            external.tool_version.as_str(),
            derived.tool_version.as_str(),
        ),
    ] {
        if left != right {
            return Err(PlanComparisonError::field(name));
        }
    }
    if external.platform != derived.platform {
        return Err(PlanComparisonError::field("platform"));
    }
    if external.contract != derived.contract {
        return Err(PlanComparisonError::field("contract"));
    }
    if external.media != derived.media {
        return Err(PlanComparisonError::field("media"));
    }
    if external.notices != derived.notices
        || external.environment_bindings != derived.environment_bindings
    {
        return Err(PlanComparisonError::field("审计字段"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn action_decision_covers_all_states() {
        let info = |version: &str, sha: &str, strategy: &str| crate::state::PkgInfo {
            name: "app".into(),
            provider: "package".into(),
            scope: None,
            source_id: None,
            version: version.into(),
            build_id: "default".into(),
            build_config_hash: None,
            build_config: None,
            strategy: strategy.into(),
            sha256: Some(sha.into()),
            dependencies: BTreeMap::new(),
            prerequisites: BTreeMap::new(),
            package_file: None,
            installed_at: None,
            status: None,
            install_fingerprint: None,
            operation_id: None,
            ledger_sha256: None,
        };
        assert_eq!(
            decide_action("1.0.0", "a", "default", "tar", None, &Drift::default(), false),
            ("install", "new")
        );
        let old = info("1.0.0", "a", "tar");
        assert_eq!(
            decide_action(
                "1.1.0",
                "b",
                "default",
                "tar",
                Some(&old),
                &Drift::default(), false
            ),
            ("upgrade", "version")
        );
        assert_eq!(
            decide_action(
                "0.9.0",
                "b",
                "default",
                "tar",
                Some(&old),
                &Drift::default(), false
            ),
            ("downgrade", "version")
        );
        assert_eq!(
            decide_action(
                "1.0.0",
                "b",
                "default",
                "tar",
                Some(&old),
                &Drift::default(), false
            ),
            ("reinstall", "content")
        );
        assert_eq!(
            decide_action(
                "1.0.0",
                "a",
                "default",
                "deb",
                Some(&old),
                &Drift::default(), false
            ),
            ("reinstall", "strategy")
        );
        assert_eq!(
            decide_action(
                "1.0.0",
                "a",
                "default",
                "tar",
                Some(&old),
                &Drift::default(), false
            ),
            ("skip", "explicit")
        );
    }

    #[test]
    fn trigger_rank_is_stable() {
        assert!(crate::contract::trigger_rank("pre_stage") < crate::contract::trigger_rank("post_commit"));
        assert!(crate::contract::trigger_rank("post_commit") < crate::contract::trigger_rank("post_install"));
    }
}
