//! xprofile.json:部署配置模板(rootdir + prefix_map 占位)。

use crate::xpkg::{Result, XpkgError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const BUILTIN_PROFILE: &str = include_str!("../../docs/examples/xprofile.json");

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Owner {
    #[serde(default)]
    pub uid: u32,
    #[serde(default)]
    pub gid: u32,
}

impl Owner {
    pub fn is_default(&self) -> bool {
        self.uid == 0 && self.gid == 0
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionMatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkg_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
}

impl PermissionMatch {
    fn is_empty(&self) -> bool {
        self.path.is_none()
            && self.pkg_type.is_none()
            && self.name.is_none()
            && self.instance.is_none()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermissionRule {
    #[serde(rename = "match")]
    pub matches: PermissionMatch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    #[serde(default)]
    pub recursive: bool,
    #[serde(default)]
    pub allow_special_bits: bool,
}

/// 解析形如 "0755" 或 "0o755" 的八进制 mode。
pub(crate) fn parse_octal_mode(text: &str) -> Result<u32> {
    let trimmed = text
        .trim()
        .trim_start_matches("0o")
        .trim_start_matches("0O");
    let mode =
        u32::from_str_radix(trimmed, 8).map_err(|_| XpkgError::new_categorized("E_PROFILE_INVALID", "profile", format!("非法 mode: {}", text)))?;
    if mode > 0o7777 {
        return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("mode 超出 0o7777: {}", text));
    }
    Ok(mode)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub spec: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub rootdir: String,
    pub default_strategy: String,
    #[serde(default)]
    pub prefix_map: BTreeMap<String, String>,
    #[serde(default)]
    pub package_prefix_map: BTreeMap<String, String>,
    #[serde(default)]
    pub instance_prefix_map: BTreeMap<String, String>,
    #[serde(default)]
    pub hooks: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<PermissionRule>,
    #[serde(default, skip_serializing_if = "Owner::is_default")]
    pub default_owner: Owner,
    /// 派生字段:install_roots(单根,模板展开后生成)
    #[serde(skip)]
    pub install_roots: Vec<String>,
}

fn expand_prefix(prefix: &str, root: &str, field: &str, key: &str) -> Result<String> {
    if let Some(suffix) = prefix.strip_prefix("{rootdir}") {
        if !suffix.is_empty() && !suffix.starts_with('/') {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!(
                "xprofile.json: {}.{} 必须以 {{rootdir}} 或 {{rootdir}}/... 形式",
                field, key
            ));
        }
        if !suffix.is_empty() && suffix.ends_with('/') {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("xprofile.json: {}.{} 不得以 / 结尾", field, key));
        }
        let relative = suffix.strip_prefix('/').unwrap_or("");
        if !relative.is_empty() {
            crate::xpkg::validate_relative_path(relative).map_err(|error| {
                XpkgError::io_categorized("E_PROFILE_INVALID", "profile", &error, format!("xprofile.json: {}.{}: {}", field, key, error))
            })?;
        }
    }
    let mut expanded = prefix.replace("{rootdir}", root);
    if expanded.starts_with("//") {
        expanded = format!("/{}", expanded.trim_start_matches('/'));
    }
    if expanded.is_empty() {
        expanded = "/".to_string();
    }
    if expanded.chars().any(char::is_control) {
        return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("xprofile.json: {}.{} 包含控制字符", field, key));
    }
    let under_root = root == "/" || expanded == root || expanded.starts_with(&format!("{}/", root));
    if !under_root
        || !expanded.starts_with('/')
        || Path::new(&expanded)
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!(
            "xprofile.json: {}.{}={} 不在 rootdir {} 之下",
            field, key, expanded, root
        ));
    }
    Ok(expanded)
}

fn valid_instance_id(value: &str) -> bool {
    crate::identity::InstanceId::parse(value).is_ok()
}

impl Profile {
    pub fn builtin() -> Result<Profile> {
        serde_json::from_str::<Profile>(BUILTIN_PROFILE)
            .map_err(|error| XpkgError::from_io_error("E_PROFILE_INVALID", "profile", &error))?
            .normalize()
    }

    pub fn builtin_value() -> Result<serde_json::Value> {
        serde_json::from_str(BUILTIN_PROFILE).map_err(|error| XpkgError::from_io_error("E_PROFILE_INVALID", "profile", &error))
    }

    /// 加载并展开模板({rootdir} 展开只发生在内存里,不落盘)。
    /// 只接受显式 profile 或内置默认，不做宿主目录发现。
    pub fn load(profile_path: Option<&Path>) -> Result<Profile> {
        let text = match profile_path {
            Some(path) => {
                if !path.is_file() {
                    return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("--in_profile 指定的文件不存在: {}", path.display()));
                }
                std::fs::read_to_string(path)
                    .map_err(|e| XpkgError::io_categorized("E_PROFILE_INVALID", "profile", &e, format!("无法读取 profile {}: {}", path.display(), e)))?
            }
            None => BUILTIN_PROFILE.to_string(),
        };
        let profile: Profile = serde_json::from_str(&text)
            .map_err(|e| XpkgError::io_categorized("E_PROFILE_INVALID", "profile", &e, format!("xprofile.json 不是合法 JSON: {}", e)))?;
        profile.normalize()
    }

    /// 模板展开:prefix_map 的 {rootdir} 占位替换为 rootdir,派生 install_roots。
    pub fn normalize(mut self) -> Result<Profile> {
        if !crate::xpkg::spec_supported(&self.spec) || self.kind != "profile" {
            return Err(crate::xpkg::unsupported(
                "xprofile.json 的 spec/type 必须为 xpn/4 和 profile".to_string(),
            ));
        }
        let name_re = regex::Regex::new(r"^[a-z0-9][a-z0-9._-]*$").unwrap();
        if !name_re.is_match(&self.name) {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("xprofile.json name 非法: {}", self.name));
        }
        if self.rootdir.chars().any(char::is_control) {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", "rootdir 不得包含控制字符".to_string());
        }
        if !self.rootdir.starts_with('/') {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!(
                "rootdir 必须是以 / 开头的绝对路径: {}",
                self.rootdir
            ));
        }
        if Path::new(&self.rootdir)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("rootdir 不得包含 ..: {}", self.rootdir));
        }
        if !["tar", "deb"].contains(&self.default_strategy.as_str()) {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("未知 default_strategy: {}", self.default_strategy));
        }
        for (field, value) in [
            ("uid", self.default_owner.uid),
            ("gid", self.default_owner.gid),
        ] {
            if value as u64 > 4_294_967_294 {
                return Err(crate::xpkg::coded_err(
                    "E_ARTIFACT_OWNER_INVALID",
                    "artifact",
                    Some(field),
                    format!("xprofile.json default_owner 数值非法: {}={}", field, value),
                ));
            }
        }
        for rule in &self.permissions {
            for (field, value) in [("uid", rule.uid), ("gid", rule.gid)] {
                if let Some(value) = value {
                    if value as u64 > 4_294_967_294 {
                        return Err(crate::xpkg::coded_err(
                            "E_ARTIFACT_OWNER_INVALID",
                            "artifact",
                            Some(field),
                            format!("xprofile.json permissions 数值非法: {}={}", field, value),
                        ));
                    }
                }
            }
        }
        if self.hook_timeout() == 0 {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", "hooks.timeout_seconds 必须大于 0".to_string());
        }
        if self.rootdir.is_empty() {
            return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", "xprofile.json 缺少 rootdir(旧格式 install_roots 已废弃)");
        }
        let root = if self.rootdir == "/" {
            "/".to_string()
        } else {
            self.rootdir.trim_end_matches('/').to_string()
        };
        let mut expanded = BTreeMap::new();
        for (kind, prefix) in &self.prefix_map {
            if !crate::xpkg::PKG_TYPES.contains(&kind.as_str()) {
                return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("xprofile.json 包含未知包类型: {}", kind));
            }
            expanded.insert(
                kind.clone(),
                expand_prefix(prefix, &root, "prefix_map", kind)?,
            );
        }
        self.prefix_map = expanded;
        for (field, names) in [
            ("package_prefix_map", self.package_prefix_map.clone()),
            ("instance_prefix_map", self.instance_prefix_map.clone()),
        ] {
            let mut expanded = BTreeMap::new();
            for (name, prefix) in &names {
                let valid = if field == "package_prefix_map" {
                    name_re.is_match(name)
                } else {
                    valid_instance_id(name)
                };
                if !valid {
                    return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("xprofile.json: {} 包含非法键 {}", field, name));
                }
                expanded.insert(name.clone(), expand_prefix(prefix, &root, field, name)?);
            }
            if field == "package_prefix_map" {
                self.package_prefix_map = expanded;
            } else {
                self.instance_prefix_map = expanded;
            }
        }
        for (index, rule) in self.permissions.iter().enumerate() {
            if rule.matches.is_empty() {
                return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!(
                    "xprofile.json: permissions[{}].match 至少需要一个条件",
                    index
                ));
            }
            if let Some(mode) = &rule.mode {
                parse_octal_mode(mode)?;
            }
            if let Some(pkg_type) = &rule.matches.pkg_type {
                if !crate::xpkg::PKG_TYPES.contains(&pkg_type.as_str()) {
                    return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!(
                        "xprofile.json: permissions[{}] 包含未知包类型: {}",
                        index, pkg_type
                    ));
                }
            }
            if let Some(instance) = &rule.matches.instance {
                if !valid_instance_id(instance) {
                    return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!(
                        "xprofile.json: permissions[{}] 实例 ID 非法: {}",
                        index, instance
                    ));
                }
            }
            if let Some(name) = &rule.matches.name {
                if !name_re.is_match(name) {
                    return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!(
                        "xprofile.json: permissions[{}] 包名非法: {}",
                        index, name
                    ));
                }
            }
        }
        self.install_roots = vec![self.rootdir.clone()];
        Ok(self)
    }

    pub fn prefix_for_instance(&self, instance_id: &str, name: &str, pkg_type: &str) -> String {
        self.instance_prefix_map
            .get(instance_id)
            .or_else(|| self.package_prefix_map.get(name))
            .or_else(|| self.prefix_map.get(pkg_type))
            .cloned()
            .unwrap_or_else(|| self.rootdir.clone())
    }

    pub fn hook_timeout(&self) -> u64 {
        self.hooks
            .get("timeout_seconds")
            .and_then(|v| v.as_u64())
            .unwrap_or(60)
    }
}

/// 把逻辑前缀映射到物理安装根下。
/// 物理路径 = install_root + 逻辑前缀；rootdir 不再参与剥离。
pub fn physical_prefix(install_root: &Path, logical_prefix: &str) -> Result<PathBuf> {
    if logical_prefix == "/" {
        return Ok(install_root.to_path_buf());
    }
    if !logical_prefix.starts_with('/') {
        return crate::xpkg::err_categorized("E_PROFILE_INVALID", "profile", format!("逻辑前缀必须是绝对路径: {:?}", logical_prefix));
    }
    let relative = logical_prefix.trim_start_matches('/');
    if relative.is_empty() {
        return Ok(install_root.to_path_buf());
    }
    crate::xpkg::validate_relative_path(relative)?;
    Ok(install_root.join(relative))
}

/// 逻辑前缀 + payload 相对路径。
pub fn physical_path(install_root: &Path, logical_prefix: &str, relative: &str) -> Result<PathBuf> {
    let mut path = physical_prefix(install_root, logical_prefix)?;
    if !relative.is_empty() {
        crate::xpkg::validate_relative_path(relative)?;
        path.push(relative);
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn physical_paths_concatenate_install_root() {
        assert_eq!(
            physical_prefix(Path::new("/"), "/opt/xpn/sdk").unwrap(),
            PathBuf::from("/opt/xpn/sdk")
        );
        assert_eq!(
            physical_prefix(Path::new("/tmp/env"), "/opt/xpn/sdk").unwrap(),
            PathBuf::from("/tmp/env/opt/xpn/sdk")
        );
        assert_eq!(
            physical_prefix(Path::new("/tmp/env"), "/").unwrap(),
            PathBuf::from("/tmp/env")
        );
        assert_eq!(
            physical_path(Path::new("/tmp/env"), "/opt/xpn", "share/app").unwrap(),
            PathBuf::from("/tmp/env/opt/xpn/share/app")
        );
        assert!(physical_prefix(Path::new("/tmp/env"), "opt/xpn").is_err());
        assert!(physical_prefix(Path::new("/tmp/env"), "/opt/../xpn").is_err());
    }

    #[test]
    fn rootdir_slash_allows_flat_logical_prefixes() {
        let profile = serde_json::from_str::<Profile>(
            r#"{"spec":"xpn/4","type":"profile","name":"flat","rootdir":"/",
                "default_strategy":"tar",
                "prefix_map":{"resource":"{rootdir}","shared_library":"{rootdir}/sdk"}}"#,
        )
        .unwrap()
        .normalize()
        .unwrap();
        assert_eq!(
            profile.prefix_for_instance("package:app#default", "app", "resource"),
            "/"
        );
        assert_eq!(
            profile.prefix_for_instance("package:app#default", "app", "shared_library"),
            "/sdk"
        );
    }
}
