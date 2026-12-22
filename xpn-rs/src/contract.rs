//! 部署契约：把包内容 + xprofile 固化为目标无关的部署形态。
//!
//! 契约在 bundle 之前生成，随 xpse 分发；plan 只做路径映射，apply 只执行。

use crate::profile::{parse_octal_mode, Profile};
use crate::xpkg::{self, Result, Xpkg};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};

pub const CONTRACT_SPEC: &str = "xpn/4";
pub const HOOK_ORDER_DEFAULT: &str = "per_instance";
/// 冻结 Schema 的 `deployment_id` 只约束字符集；实现额外加上限避免无界状态键。
pub const MAX_DEPLOYMENT_ID_LEN: usize = 256;

/// PD-005/AD-036：deployment_id 是部署身份，必须由发布端显式分配且跨版本稳定。
pub fn validate_deployment_id(value: &str) -> Result<()> {
    if value.is_empty() {
        return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", "契约 deployment_id 不能为空".to_string());
    }
    if value.len() > MAX_DEPLOYMENT_ID_LEN {
        return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
            "契约 deployment_id 超过 {} 字符上限",
            MAX_DEPLOYMENT_ID_LEN
        ));
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | ':' | '-'))
    {
        return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
            "契约 deployment_id 非法（仅允许 [A-Za-z0-9._:-]）: {}",
            value
        ));
    }
    Ok(())
}

const TRIGGER_ORDER: [&str; 7] = [
    "pre_stage",
    "post_stage",
    "pre_commit",
    "post_commit",
    "post_install",
    "pre_remove",
    "post_remove",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub spec: String,
    #[serde(rename = "type")]
    pub kind: String,
    /// PD-005/OWNER-DECISION-004/AD-036：跨版本稳定的部署标识，必填。
    /// 只能由 `contract --deployment_id` 显式分配，缺失时不得用摘要或随机值代替。
    pub deployment_id: String,
    pub tool_version: String,
    pub created_at: String,
    pub profile: ProfileRef,
    pub lock: LockRef,
    pub packages: Vec<PackageSpec>,
    pub entries: Vec<Entry>,
    pub directories: Vec<Directory>,
    pub hooks: Vec<HookSpec>,
    pub hook_order: String,
    pub conffiles: Vec<Conffile>,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProfileRef {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LockRef {
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackageSpec {
    pub instance_id: String,
    pub name: String,
    pub version: String,
    pub build_id: String,
    pub source_id: String,
    pub build_config_hash: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_environment_sha256: Option<String>,
    pub file: String,
    pub sha256: String,
    pub arch: String,
    pub logical_prefix: String,
    pub pkg_type: String,
    pub strategy: String,
    pub dependencies: BTreeMap<String, PackageDependency>,
    pub prerequisites: BTreeMap<String, String>,
    pub conffiles: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackageDependency {
    pub name: String,
    pub range: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Conffile {
    pub instance_id: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub instance_id: String,
    pub path: String,
    pub kind: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_staged: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_final: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_staged: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256_final: Option<String>,
    pub mtime: i64,
    pub substitute: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub package: String,
    pub member: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Directory {
    pub instance_id: String,
    #[serde(
        serialize_with = "serialize_directory_path",
        deserialize_with = "deserialize_directory_path"
    )]
    pub path: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

fn serialize_directory_path<S>(path: &str, serializer: S) -> std::result::Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(if path.is_empty() { "/" } else { path })
}

fn deserialize_directory_path<'de, D>(deserializer: D) -> std::result::Result<String, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let path = String::deserialize(deserializer)?;
    match path.as_str() {
        "/" => Ok(String::new()),
        "" => Err(serde::de::Error::custom(
            "contract directory 根路径必须使用 /，不允许空字符串",
        )),
        _ => Ok(path),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HookSpec {
    pub instance_id: String,
    pub trigger: String,
    pub member: String,
    pub sha256: String,
    pub timeout: u64,
    pub failure: String,
    pub cwd: String,
    pub env: HookEnv,
    pub purity: String,
    pub outputs: Vec<String>,
    pub order: u32,
    pub idempotent: bool,
    pub exclusive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HookEnv {
    pub inherit: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub set: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Resolved {
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl Contract {
    /// C-DEC-02：语义 digest 排除 digest 自身与 created_at；对象键由 serde_json 的 BTreeMap 保证有序。
    /// 原始字节完整性由 media.json 的 contract.sha256 绑定（包含 created_at）。
    pub fn canonical_value(&self) -> Result<Value> {
        let mut value = serde_json::to_value(self)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_CONTRACT_INVALID", "contract", &e, format!("契约序列化失败: {}", e)))?;
        if let Some(object) = value.as_object_mut() {
            object.remove("digest");
            object.remove("created_at");
        }
        Ok(value)
    }

    pub fn recompute_digest(&mut self) -> Result<()> {
        let value = self.canonical_value()?;
        let text = serde_json::to_string(&value)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_CONTRACT_INVALID", "contract", &e, format!("契约序列化失败: {}", e)))?;
        self.digest = format!("sha256:{}", xpkg::sha256_bytes(text.as_bytes()));
        Ok(())
    }

    pub fn to_canonical_json(&self) -> Result<String> {
        let value = serde_json::to_value(self)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_CONTRACT_INVALID", "contract", &e, format!("契约序列化失败: {}", e)))?;
        serde_json::to_string(&value).map_err(|e| xpkg::XpkgError::io_categorized("E_CONTRACT_INVALID", "contract", &e, format!("契约序列化失败: {}", e)))
    }

    pub fn validate(&self) -> Result<()> {
        for package in &self.packages {
            if let Some(value) = &package.build_environment_sha256 {
                if !(value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
                {
                    return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                        "Contract 包 {} 的 build_environment_sha256 非法",
                        package.instance_id
                    ));
                }
            }
            if package.pkg_type == "ros" && package.build_environment_sha256.is_none() {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "ROS 包 {} 缺少 build_environment_sha256（C-DEC-04）",
                    package.instance_id
                ));
            }
        }
        if self.spec != CONTRACT_SPEC || self.kind != "contract" {
            return Err(xpkg::unsupported(
                "契约 spec/type 必须为 xpn/4 contract".to_string(),
            ));
        }
        if !["per_instance", "global_phases"].contains(&self.hook_order.as_str()) {
            return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("契约 hook_order 非法: {}", self.hook_order));
        }
        for (path, uid, gid) in self
            .entries
            .iter()
            .map(|entry| (entry.path.as_str(), entry.uid, entry.gid))
            .chain(
                self.directories
                    .iter()
                    .map(|directory| (directory.path.as_str(), directory.uid, directory.gid)),
            )
        {
            for (field, value) in [("uid", uid), ("gid", gid)] {
                if value as u64 > 4_294_967_294 {
                    return Err(xpkg::coded_err(
                        "E_ARTIFACT_OWNER_INVALID",
                        "artifact",
                        Some(field),
                        format!("契约 owner 数值非法: {} {}={}", path, field, value),
                    ));
                }
            }
        }
        validate_deployment_id(&self.deployment_id)?;
        if self.tool_version.trim().is_empty() {
            return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", "契约 tool_version 不能为空".to_string());
        }
        if !xpkg::is_utc_iso8601(&self.created_at) {
            return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("契约 created_at 非法: {}", self.created_at));
        }
        // M2：包集合是契约身份的一部分，必须非空、实例/文件唯一。
        if self.packages.is_empty() {
            return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", "契约 packages 不能为空".to_string());
        }
        let mut package_ids = BTreeSet::new();
        // 同一个 .zxp 可以被 private scope 实例化多次（instance_id 不同）；
        // 因此 file 重复只在包身份（name/version/build/sha）不同时才是歧义。
        let mut package_files: BTreeMap<String, (String, String, String, String)> = BTreeMap::new();
        for package in &self.packages {
            if !package_ids.insert(package.instance_id.clone()) {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约 package instance_id 重复: {}",
                    package.instance_id
                ));
            }
            let identity = (
                package.name.clone(),
                package.version.clone(),
                package.build_id.clone(),
                package.sha256.clone(),
            );
            if let Some(previous) = package_files.get(&package.file) {
                if previous != &identity {
                    return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                        "契约 package file 重复但包身份不同: {}",
                        package.file
                    ));
                }
            } else {
                package_files.insert(package.file.clone(), identity);
            }
            if !package.logical_prefix.starts_with('/') {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约 package logical_prefix 必须是绝对路径: {}",
                    package.instance_id
                ));
            }
            // MVP-OD-15：arch=all 不进入契约/目标机部署；必须按具体架构打包。
            if !["amd64", "arm64"].contains(&package.arch.as_str()) {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约不支持架构 {}（package {}）；请用 --arch amd64|arm64 重新打包",
                    package.arch, package.instance_id
                ));
            }
        }
        // M2：所有部署对象必须引用契约内的包实例。
        let require_package = |instance_id: &str, what: &str| -> Result<()> {
            if package_ids.contains(instance_id) {
                Ok(())
            } else {
                crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("契约 {} 引用了未声明的实例: {}", what, instance_id))
            }
        };
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            require_package(&entry.instance_id, "entry")?;
            if !seen.insert((entry.instance_id.clone(), entry.path.clone())) {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约路径重复: {}:{}",
                    entry.instance_id, entry.path
                ));
            }
            // M1-FINAL-A-01/A-03：条目路径与来源必须自证合法，避免下游消费者
            // 依赖“稍后再校验”而被重签契约绕过。
            xpkg::validate_relative_path(&entry.path)?;
            if !["file", "link"].contains(&entry.kind.as_str()) {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("契约条目类型非法: {}", entry.kind));
            }
            // 产品边界：部署、校验、stage/strategy 与 undo 备份都需要 owner 可读；
            // 不支持 owner 不可读的文件模式（mode & 0o400 == 0）。
            if entry.kind == "file" && entry.mode & 0o400 == 0 {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "文件条目 mode 必须包含 owner 读权限（不支持不可读文件模式）: {}:{}",
                    entry.instance_id, entry.path
                ));
            }
            let source = entry.source.as_ref().ok_or_else(|| {
                xpkg::XpkgError::new_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约条目缺少 source: {}:{}",
                    entry.instance_id, entry.path
                ))
            })?;
            if source.package.trim().is_empty() || source.member.trim().is_empty() {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约条目 source 不能为空: {}:{}",
                    entry.instance_id, entry.path
                ));
            }
            xpkg::validate_relative_path(&source.member)?;
            let payload_rel = source.member.strip_prefix("payload/").ok_or_else(|| {
                xpkg::XpkgError::new_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约条目 source.member 不在 payload/ 下: {}:{}",
                    entry.instance_id, source.member
                ))
            })?;
            xpkg::validate_payload_path(payload_rel)?;
            if entry.kind == "file" && entry.sha256_final.is_none() {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("文件条目缺少 sha256_final: {}", entry.path));
            }
            if entry.kind == "link" {
                let target = entry.target.as_ref().ok_or_else(|| {
                    xpkg::XpkgError::new_categorized("E_CONTRACT_INVALID", "contract", format!("链接条目缺少 target: {}", entry.path))
                })?;
                xpkg::validate_link_target(&entry.path, target)?;
            }
        }
        let mut directory_ids = BTreeSet::new();
        for directory in &self.directories {
            require_package(&directory.instance_id, "directory")?;
            if !directory_ids.insert((directory.instance_id.clone(), directory.path.clone())) {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约目录重复: {}:{}",
                    directory.instance_id,
                    if directory.path.is_empty() {
                        "/"
                    } else {
                        directory.path.as_str()
                    }
                ));
            }
            if !directory.path.is_empty() {
                xpkg::validate_relative_path(&directory.path)?;
            }
        }
        for conffile in &self.conffiles {
            require_package(&conffile.instance_id, "conffile")?;
            if conffile.path.is_empty() {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                    "契约 conffile 路径不能为空: {}",
                    conffile.instance_id
                ));
            }
            xpkg::validate_relative_path(&conffile.path)?;
        }
        for package in &self.packages {
            // M1-FINAL-A-04：packages[].file 必须是介质内相对路径；绝对路径或
            // `..` 逃逸在契约层直接拒绝，locate_package 再做 canonical containment。
            xpkg::validate_relative_path(&package.file)?;
        }
        let dirs: BTreeSet<(&str, &str)> = self
            .directories
            .iter()
            .map(|dir| (dir.instance_id.as_str(), dir.path.as_str()))
            .collect();
        for entry in &self.entries {
            for parent in parent_paths(&entry.path) {
                if !dirs.contains(&(entry.instance_id.as_str(), parent.as_str())) {
                    return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                        "目录未声明: {}:{}",
                        entry.instance_id,
                        if parent.is_empty() {
                            "/"
                        } else {
                            parent.as_str()
                        }
                    ));
                }
            }
        }
        for hook in &self.hooks {
            require_package(&hook.instance_id, "hook")?;
            if !hook.member.starts_with("hooks/") {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("契约 hook member 非法: {}", hook.member));
            }
            if !TRIGGER_ORDER.contains(&hook.trigger.as_str()) {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("未知 trigger: {}", hook.trigger));
            }
            if !["fail", "warn"].contains(&hook.failure.as_str()) {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("未知 failure 策略: {}", hook.failure));
            }
            if !["pure", "bounded", "impure"].contains(&hook.purity.as_str()) {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("未知 purity: {}", hook.purity));
            }
        }
        Ok(())
    }
}

/// 从介质生成契约。`profile_path=None` 时使用内置 profile。
pub fn run_contract(
    media: &Path,
    out: &Path,
    profile_path: Option<&Path>,
    deployment_id: &str,
    created_at: Option<&str>,
) -> Result<PathBuf> {
    let contract = build(media, profile_path, deployment_id, created_at)?;
    let value: Value = serde_json::from_str(&contract.to_canonical_json()?)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_CONTRACT_INVALID", "contract", &e, format!("契约序列化失败: {}", e)))?;
    crate::action::write_json_atomic(out, &value)?;
    Ok(out.to_path_buf())
}

pub fn build(
    media: &Path,
    profile_path: Option<&Path>,
    deployment_id: &str,
    created_at: Option<&str>,
) -> Result<Contract> {
    validate_deployment_id(deployment_id)?;
    let profile = Profile::load(profile_path)?;
    let profile_sha256 = match profile_path {
        Some(path) => xpkg::sha256_file(path)?,
        None => {
            let value = Profile::builtin_value()?;
            let bytes = serde_json::to_string_pretty(&value)
                .map_err(|error| xpkg::XpkgError::from_io_error("E_CONTRACT_INVALID", "contract", &error))?;
            xpkg::sha256_bytes(bytes.as_bytes())
        }
    };
    let lock_path = locate_lock(media)?;
    let (lock, lock_bytes) =
        crate::json_io::read_strict_json_and_bytes_for(&lock_path, "E_CONTRACT_INVALID", "contract")?;
    let index = crate::resolve::load_index(media)?;
    let mut selected = crate::resolve::selected_entries_with_ids(&index, &lock)?;
    selected.sort_by(|a, b| a.0.cmp(&b.0));

    let mut packages = Vec::new();
    let mut entries = Vec::new();
    let mut directories = BTreeSet::new();
    let mut hooks = Vec::new();
    let mut conffiles = Vec::new();

    for (instance_id, entry) in &selected {
        let package_path = crate::index::source_package_path(media, entry, &index)?;
        let actual = xpkg::sha256_file(&package_path)?;
        if actual != entry.sha256 {
            return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
                "包摘要不符: {} 期望 {} 实际 {}",
                entry.file, entry.sha256, actual
            ));
        }
        let xpkg = crate::index::read_zxp_xpkg(&package_path)?;
        crate::index::validate_index_entry(entry, &xpkg)?;
        let logical_prefix = profile.prefix_for_instance(instance_id, &entry.name, &entry.pkg_type);
        packages.push(PackageSpec {
            instance_id: instance_id.clone(),
            name: entry.name.clone(),
            version: entry.version.clone(),
            build_id: entry.build_id.clone(),
            source_id: entry.source_id.clone(),
            build_config_hash: entry.build_config_hash.clone(),
            build_environment_sha256: entry.build_environment_sha256.clone(),
            file: entry.file.clone(),
            sha256: entry.sha256.clone(),
            arch: entry.arch.clone(),
            logical_prefix: logical_prefix.clone(),
            pkg_type: entry.pkg_type.clone(),
            strategy: profile.default_strategy.clone(),
            dependencies: entry
                .dependencies
                .iter()
                .map(|(name, dependency)| {
                    (
                        name.clone(),
                        PackageDependency {
                            name: name.clone(),
                            range: dependency.range.clone(),
                        },
                    )
                })
                .collect(),
            prerequisites: entry.prerequisites.clone(),
            conffiles: entry.conffiles.clone(),
        });
        collect_payload(
            &package_path,
            instance_id,
            &entry.name,
            entry,
            &profile,
            &logical_prefix,
            &mut entries,
            &mut directories,
        )?;
        collect_hooks(&package_path, instance_id, &xpkg, &profile, &mut hooks)?;
        for rel in &xpkg.conffiles {
            conffiles.push(Conffile {
                instance_id: instance_id.clone(),
                path: xpkg::instance_payload_path(instance_id, rel)?,
            });
        }
    }

    hooks.sort_by(|a, b| {
        (
            trigger_rank(&a.trigger),
            a.order,
            a.instance_id.as_str(),
            a.member.as_str(),
        )
            .cmp(&(
                trigger_rank(&b.trigger),
                b.order,
                b.instance_id.as_str(),
                b.member.as_str(),
            ))
    });
    conffiles.sort_by(|left, right| {
        (&left.instance_id, &left.path).cmp(&(&right.instance_id, &right.path))
    });
    conffiles
        .dedup_by(|left, right| left.instance_id == right.instance_id && left.path == right.path);

    let directories = directories
        .into_iter()
        .map(|(instance_id, path)| -> Result<Directory> {
            let resolved = resolve_permissions(0o755, &path, "", "", &instance_id, true, &profile)?;
            Ok(Directory {
                instance_id,
                path,
                mode: resolved.mode,
                uid: resolved.uid,
                gid: resolved.gid,
            })
        })
        .collect::<Result<Vec<_>>>()?;

    let mut contract = Contract {
        spec: CONTRACT_SPEC.to_string(),
        kind: "contract".to_string(),
        deployment_id: deployment_id.to_string(),
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        created_at: match created_at {
            Some(value) => value.to_string(),
            None => xpkg::now_utc_iso()?,
        },
        profile: ProfileRef {
            name: profile.name.clone(),
            sha256: profile_sha256,
        },
        lock: LockRef {
            sha256: xpkg::sha256_bytes(&lock_bytes),
        },
        packages,
        entries,
        directories,
        hooks,
        hook_order: HOOK_ORDER_DEFAULT.to_string(),
        conffiles,
        digest: String::new(),
    };
    contract.entries.sort_by(|a, b| {
        (a.instance_id.as_str(), a.path.as_str()).cmp(&(b.instance_id.as_str(), b.path.as_str()))
    });
    contract.validate()?;
    contract.recompute_digest()?;
    Ok(contract)
}

fn locate_lock(media: &Path) -> Result<PathBuf> {
    let direct = media.join("xp_lock.json");
    if direct.is_file() {
        return Ok(direct);
    }
    let pointer = media.join("successful-resolve.json");
    if pointer.is_file() {
        let value: Value =
            crate::json_io::read_strict_json_for(&pointer, "E_CONTRACT_INVALID", "contract")?;
        if let Some(recorded) = value["output"]["lock"].as_str() {
            let path = PathBuf::from(recorded);
            if path.is_file() {
                return Ok(path);
            }
            if let Some(name) = path.file_name() {
                let archived = media.join(name);
                if archived.is_file() {
                    return Ok(archived);
                }
            }
        }
    }
    crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!(
        "介质缺少 xp_lock.json: {}；先执行 xpn resolve",
        media.display()
    ))
}

#[allow(clippy::too_many_arguments)]
fn collect_payload(
    package: &Path,
    instance_id: &str,
    package_name: &str,
    entry: &crate::index::IndexEntry,
    profile: &Profile,
    logical_prefix: &str,
    entries: &mut Vec<Entry>,
    directories: &mut BTreeSet<(String, String)>,
) -> Result<()> {
    let hashes = crate::xpkg::read_strict_hashes(package)?;
    xpkg::validate_payload_hashes(&hashes)?;
    let files: BTreeMap<String, String> =
        serde_json::from_value(hashes["files"].clone()).unwrap_or_default();
    let links: BTreeMap<String, String> =
        serde_json::from_value(hashes["links"].clone()).unwrap_or_default();
    let replacements = substitution_pairs(instance_id, logical_prefix)?;

    let file = File::open(package)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_CONTRACT_INVALID", "contract", &e, format!("无法读取 {}: {}", package.display(), e)))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_CONTRACT_INVALID", "contract", &e, format!("不是合法归档 {}: {}", package.display(), e)))?;
    xpkg::validate_zip_archive(&mut archive, package)?;
    let mut total = 0u64;

    for (rel, wanted) in &files {
        let member_name = format!("payload/{}", rel);
        let (size, sha, is_text, mode, mtime) = {
            let mut member = archive.by_name(&member_name).map_err(|_| {
                xpkg::XpkgError::new_categorized("E_CONTRACT_INVALID", "contract", format!("包内缺少 {}: {}", member_name, package.display()))
            })?;
            let inspected = xpkg::inspect_stream(
                &mut member,
                xpkg::MAX_ARCHIVE_MEMBER_SIZE,
                &mut total,
                false,
            )?;
            (
                inspected.size,
                inspected.sha256,
                inspected.is_text,
                member.unix_mode().unwrap_or(0o644),
                datetime_to_epoch(member.last_modified().unwrap_or(zip::DateTime::default())),
            )
        };
        if sha != *wanted {
            return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("解压校验失败: {}:{}", instance_id, rel));
        }
        let final_rel = xpkg::instance_payload_path(instance_id, rel)?;
        let (sha_final, size_final, substitute) = if is_text {
            let mut member = archive.by_name(&member_name).map_err(|_| {
                xpkg::XpkgError::new_categorized("E_CONTRACT_INVALID", "contract", format!("包内缺少 {}: {}", member_name, package.display()))
            })?;
            let refs: Vec<(&[u8], &[u8])> = replacements
                .iter()
                .map(|(pattern, replacement)| (*pattern, replacement.as_slice()))
                .collect();
            let outcome = xpkg::replace_stream(&mut member, &mut std::io::sink(), &refs)?;
            if outcome.replacements > 0 {
                (outcome.sha256, outcome.written, true)
            } else {
                (sha.clone(), size, false)
            }
        } else {
            (sha.clone(), size, false)
        };
        let resolved = resolve_permissions(
            xpkg::sanitized_mode(mode),
            &final_rel,
            &entry.pkg_type,
            &entry.name,
            instance_id,
            false,
            profile,
        )?;
        entries.push(Entry {
            instance_id: instance_id.to_string(),
            path: final_rel.clone(),
            kind: "file".to_string(),
            mode: resolved.mode,
            uid: resolved.uid,
            gid: resolved.gid,
            size_staged: Some(size),
            size_final: Some(size_final),
            sha256_staged: Some(sha),
            sha256_final: Some(sha_final),
            mtime,
            substitute,
            source: Some(Source {
                package: package_name.to_string(),
                member: member_name,
            }),
            target: None,
        });
        for parent in parent_paths(&final_rel) {
            directories.insert((instance_id.to_string(), parent));
        }
    }

    for (rel, target) in &links {
        let final_rel = xpkg::instance_payload_path(instance_id, rel)?;
        let relocated = xpkg::instance_link_target(instance_id, rel, target)?;
        let resolved = resolve_permissions(
            0o777,
            &final_rel,
            &entry.pkg_type,
            &entry.name,
            instance_id,
            false,
            profile,
        )?;
        entries.push(Entry {
            instance_id: instance_id.to_string(),
            path: final_rel.clone(),
            kind: "link".to_string(),
            mode: resolved.mode,
            uid: resolved.uid,
            gid: resolved.gid,
            size_staged: None,
            size_final: None,
            sha256_staged: None,
            sha256_final: None,
            mtime: 0,
            substitute: false,
            source: Some(Source {
                package: package_name.to_string(),
                member: format!("payload/{}", rel),
            }),
            target: Some(relocated),
        });
        for parent in parent_paths(&final_rel) {
            directories.insert((instance_id.to_string(), parent));
        }
    }

    let package_xpkg = crate::index::read_zxp_xpkg(package)?;
    for relative in &package_xpkg.directories {
        let final_rel = xpkg::instance_payload_path(instance_id, relative)?;
        directories.insert((instance_id.to_string(), final_rel.clone()));
        for parent in parent_paths(&final_rel) {
            directories.insert((instance_id.to_string(), parent));
        }
    }
    directories.insert((instance_id.to_string(), String::new()));
    Ok(())
}

fn collect_hooks(
    package: &Path,
    instance_id: &str,
    xpkg: &Xpkg,
    profile: &Profile,
    hooks: &mut Vec<HookSpec>,
) -> Result<()> {
    for (phase, member) in &xpkg.hooks {
        let (trigger, failure) = match phase.as_str() {
            "pre_install" => ("pre_stage", "fail"),
            "post_install" => ("post_commit", "warn"),
            "pre_remove" => ("pre_remove", "fail"),
            "post_remove" => ("post_remove", "warn"),
            other => {
                return crate::xpkg::err_categorized("E_CONTRACT_INVALID", "contract", format!("未知 hook 阶段: {}", other));
            }
        };
        let data = crate::xpkg::read_archive_member(package, member, xpkg::MAX_METADATA_SIZE)?;
        hooks.push(HookSpec {
            instance_id: instance_id.to_string(),
            trigger: trigger.to_string(),
            member: member.clone(),
            sha256: xpkg::sha256_bytes(&data),
            timeout: profile.hook_timeout(),
            failure: failure.to_string(),
            cwd: "instance_root".to_string(),
            env: HookEnv {
                inherit: false,
                set: BTreeMap::new(),
            },
            purity: "impure".to_string(),
            outputs: Vec::new(),
            order: 100,
            idempotent: false,
            exclusive: true,
        });
    }
    Ok(())
}

pub(crate) fn substitution_pairs<'a>(
    instance_id: &'a str,
    prefix: &'a str,
) -> Result<Vec<(&'a [u8], Vec<u8>)>> {
    let scope = xpkg::instance_scope(instance_id).unwrap_or("");
    let libdir_rel = xpkg::instance_payload_path(instance_id, "lib")?;
    let libdir = format!("{}/{}", prefix.trim_end_matches('/'), libdir_rel);
    Ok(vec![
        (b"@XPN_PREFIX@", prefix.as_bytes().to_vec()),
        (b"@XPN_INSTANCE_ID@", instance_id.as_bytes().to_vec()),
        (b"@XPN_SCOPE@", scope.as_bytes().to_vec()),
        (b"@XPN_INSTANCE_PREFIX@", prefix.as_bytes().to_vec()),
        (b"@XPN_INSTANCE_LIBDIR@", libdir.into_bytes()),
    ])
}

pub fn substitute_bytes(data: &[u8], pairs: &[(&[u8], Vec<u8>)]) -> (Vec<u8>, bool) {
    let mut output = data.to_vec();
    for (pattern, replacement) in pairs {
        output = replace_all(&output, pattern, replacement);
    }
    let changed = pairs.iter().any(|(pattern, _)| contains(data, pattern));
    (output, changed)
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn replace_all(haystack: &[u8], needle: &[u8], replacement: &[u8]) -> Vec<u8> {
    if needle.is_empty() {
        return haystack.to_vec();
    }
    let mut output = Vec::with_capacity(haystack.len());
    let mut index = 0;
    while index < haystack.len() {
        if index + needle.len() <= haystack.len()
            && &haystack[index..index + needle.len()] == needle
        {
            output.extend_from_slice(replacement);
            index += needle.len();
        } else {
            output.push(haystack[index]);
            index += 1;
        }
    }
    output
}

fn parent_paths(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = path;
    while let Some((parent, _)) = current.rsplit_once('/') {
        out.push(parent.to_string());
        current = parent;
    }
    out.push(String::new());
    out
}

pub(crate) fn trigger_rank(trigger: &str) -> usize {
    TRIGGER_ORDER
        .iter()
        .position(|item| *item == trigger)
        .unwrap_or(TRIGGER_ORDER.len())
}

#[allow(clippy::too_many_arguments)]
pub fn resolve_permissions(
    base_mode: u32,
    path: &str,
    pkg_type: &str,
    name: &str,
    instance_id: &str,
    is_dir: bool,
    profile: &Profile,
) -> Result<Resolved> {
    let mut mode = if is_dir { 0o755 } else { base_mode };
    let mut uid = profile.default_owner.uid;
    let mut gid = profile.default_owner.gid;
    for rule in &profile.permissions {
        if !rule_matches(rule, path, pkg_type, name, instance_id) {
            continue;
        }
        if let Some(text) = &rule.mode {
            let parsed = parse_octal_mode(text)?;
            mode = if rule.allow_special_bits {
                parsed
            } else {
                parsed & 0o777
            };
        }
        if let Some(value) = rule.uid {
            uid = value;
        }
        if let Some(value) = rule.gid {
            gid = value;
        }
    }
    Ok(Resolved { mode, uid, gid })
}

fn rule_matches(
    rule: &crate::profile::PermissionRule,
    path: &str,
    pkg_type: &str,
    name: &str,
    instance_id: &str,
) -> bool {
    let m = &rule.matches;
    if let Some(expected) = &m.path {
        if !path_matches(expected, path, rule.recursive) {
            return false;
        }
    }
    if let Some(expected) = &m.pkg_type {
        if expected != pkg_type {
            return false;
        }
    }
    if let Some(expected) = &m.name {
        if expected != name {
            return false;
        }
    }
    if let Some(expected) = &m.instance {
        if expected != instance_id {
            return false;
        }
    }
    true
}

fn path_matches(pattern: &str, path: &str, recursive: bool) -> bool {
    if glob_match(pattern, path) {
        return true;
    }
    if !recursive {
        return false;
    }
    let mut current = path;
    while let Some((parent, _)) = current.rsplit_once('/') {
        if glob_match(pattern, parent) {
            return true;
        }
        current = parent;
    }
    false
}

/// `*` 不跨 `/`，`**` 跨任意层级，`?` 匹配一个非 `/` 字符。
pub fn glob_match(pattern: &str, path: &str) -> bool {
    glob(pattern.as_bytes(), path.as_bytes())
}

fn glob(pattern: &[u8], text: &[u8]) -> bool {
    if pattern.is_empty() {
        return text.is_empty();
    }
    if pattern.starts_with(b"**") {
        let rest = &pattern[2..];
        if rest.first() == Some(&b'/') {
            if glob(&rest[1..], text) {
                return true;
            }
            return (0..=text.len()).any(|index| glob(&rest[1..], &text[index..]));
        }
        return (0..=text.len()).any(|index| glob(rest, &text[index..]));
    }
    match pattern[0] {
        b'*' => {
            for index in 0..=text.len() {
                if text[..index].contains(&b'/') {
                    break;
                }
                if glob(&pattern[1..], &text[index..]) {
                    return true;
                }
            }
            false
        }
        b'?' => !text.is_empty() && text[0] != b'/' && glob(&pattern[1..], &text[1..]),
        byte => !text.is_empty() && text[0] == byte && glob(&pattern[1..], &text[1..]),
    }
}

/// zip 时间按 UTC 解释；默认值 1980-01-01 对应 315532800。
pub fn datetime_to_epoch(value: zip::DateTime) -> i64 {
    let days = days_from_civil(
        value.year() as i64,
        value.month() as i64,
        value.day() as i64,
    );
    days * 86_400 + value.hour() as i64 * 3_600 + value.minute() as i64 * 60 + value.second() as i64
}

fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{PermissionMatch, PermissionRule};

    fn rule(path: Option<&str>, mode: Option<&str>, uid: Option<u32>) -> PermissionRule {
        PermissionRule {
            matches: PermissionMatch {
                path: path.map(str::to_string),
                ..Default::default()
            },
            mode: mode.map(str::to_string),
            uid,
            gid: None,
            recursive: false,
            allow_special_bits: false,
        }
    }

    #[test]
    fn glob_star_does_not_cross_slash() {
        assert!(glob_match("bin/*", "bin/app"));
        assert!(!glob_match("bin/*", "bin/sub/app"));
        assert!(glob_match("etc/**", "etc/a/b"));
    }

    #[test]
    fn permission_rules_apply_in_order() {
        let profile = Profile {
            spec: "xpn/4".into(),
            kind: "profile".into(),
            name: "test".into(),
            rootdir: "/opt/xpn".into(),
            default_strategy: "tar".into(),
            prefix_map: BTreeMap::new(),
            package_prefix_map: BTreeMap::new(),
            instance_prefix_map: BTreeMap::new(),
            hooks: BTreeMap::new(),
            permissions: vec![
                rule(Some("bin/*"), Some("0755"), Some(10)),
                rule(Some("bin/app"), Some("0700"), Some(20)),
            ],
            default_owner: crate::profile::Owner { uid: 1, gid: 2 },
            install_roots: Vec::new(),
        };
        let resolved = resolve_permissions(
            0o644,
            "bin/app",
            "executable",
            "app",
            "package:app#default",
            false,
            &profile,
        )
        .unwrap();
        assert_eq!(resolved.mode, 0o700);
        assert_eq!(resolved.uid, 20);
        assert_eq!(resolved.gid, 2);
    }

    #[test]
    fn recursive_rule_matches_descendants() {
        let mut rule = rule(Some("share/data"), Some("0700"), None);
        rule.recursive = true;
        let profile = Profile {
            spec: "xpn/4".into(),
            kind: "profile".into(),
            name: "test".into(),
            rootdir: "/opt/xpn".into(),
            default_strategy: "tar".into(),
            prefix_map: BTreeMap::new(),
            package_prefix_map: BTreeMap::new(),
            instance_prefix_map: BTreeMap::new(),
            hooks: BTreeMap::new(),
            permissions: vec![rule],
            default_owner: crate::profile::Owner::default(),
            install_roots: Vec::new(),
        };
        let resolved = resolve_permissions(
            0o644,
            "share/data/file",
            "resource",
            "app",
            "package:app#default",
            false,
            &profile,
        )
        .unwrap();
        assert_eq!(resolved.mode, 0o700);
    }

    #[test]
    fn default_datetime_is_1980() {
        assert_eq!(datetime_to_epoch(zip::DateTime::default()), 315_532_800);
    }

    fn minimal_contract() -> Contract {
        let instance_id = "package:app#default".to_string();
        Contract {
            spec: CONTRACT_SPEC.to_string(),
            kind: "contract".to_string(),
            deployment_id: "dep".to_string(),
            tool_version: "4.0.0".to_string(),
            created_at: "2026-01-01T00:00:00Z".to_string(),
            profile: ProfileRef {
                name: "test".to_string(),
                sha256: "a".repeat(64),
            },
            lock: LockRef {
                sha256: "b".repeat(64),
            },
            packages: vec![PackageSpec {
                instance_id: instance_id.clone(),
                name: "app".to_string(),
                version: "0.1.0".to_string(),
                build_id: "default".to_string(),
                source_id: "media".to_string(),
                build_config_hash: "d".repeat(64),
                build_environment_sha256: None,
                file: "dist/app.zxp".to_string(),
                sha256: "e".repeat(64),
                arch: "amd64".to_string(),
                logical_prefix: "/opt/xpn".to_string(),
                pkg_type: "resource".to_string(),
                strategy: "tar".to_string(),
                dependencies: BTreeMap::new(),
                prerequisites: BTreeMap::new(),
                conffiles: Vec::new(),
            }],
            entries: vec![Entry {
                instance_id: instance_id.clone(),
                path: "bin/app".to_string(),
                kind: "file".to_string(),
                mode: 0o755,
                uid: 0,
                gid: 0,
                size_staged: Some(1),
                size_final: Some(1),
                sha256_staged: Some("c".repeat(64)),
                sha256_final: Some("c".repeat(64)),
                mtime: 0,
                substitute: false,
                source: Some(Source {
                    package: "app".to_string(),
                    member: "payload/bin/app".to_string(),
                }),
                target: None,
            }],
            directories: vec![
                Directory {
                    instance_id: instance_id.clone(),
                    path: "bin".to_string(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                },
                Directory {
                    instance_id,
                    path: String::new(),
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                },
            ],
            hooks: Vec::new(),
            hook_order: "per_instance".to_string(),
            conffiles: Vec::new(),
            digest: String::new(),
        }
    }

    #[test]
    fn contract_rejects_missing_source_and_escaping_paths() {
        let contract = minimal_contract();
        contract.validate().unwrap();

        let mut missing_source = minimal_contract();
        missing_source.entries[0].source = None;
        assert!(missing_source.validate().unwrap_err().message.contains("source"));

        let mut escaping_entry = minimal_contract();
        escaping_entry.entries[0].path = "../../evil".to_string();
        assert!(escaping_entry
            .validate()
            .unwrap_err()
            .message
            .contains("非法相对路径"));

        let mut absolute_package = minimal_contract();
        absolute_package.packages[0].file = "/tmp/evil.zxp".to_string();
        assert!(absolute_package
            .validate()
            .unwrap_err()
            .message
            .contains("非法相对路径"));
    }

    #[test]
    fn duplicate_package_file_is_allowed_only_for_same_identity() {
        let mut same = minimal_contract();
        let mut scoped = same.packages[0].clone();
        scoped.instance_id = "project_a/package:app#default".to_string();
        same.packages.push(scoped);
        same.validate().unwrap();

        let mut different = minimal_contract();
        let mut other = different.packages[0].clone();
        other.instance_id = "package:other#default".to_string();
        other.name = "other".to_string();
        different.packages.push(other);
        let error = different.validate().unwrap_err();
        assert!(error.message.contains("package file 重复但包身份不同"));
    }

    #[test]
    fn substitution_marks_changed_and_replaces() {
        let pairs = vec![(b"@XPN_PREFIX@".as_slice(), b"/opt/xpn".to_vec())];
        let (out, changed) = substitute_bytes(b"path=@XPN_PREFIX@/bin", &pairs);
        assert!(changed);
        assert_eq!(out, b"path=/opt/xpn/bin".to_vec());
        let (_, changed) = substitute_bytes(b"plain", &pairs);
        assert!(!changed);
    }
}
