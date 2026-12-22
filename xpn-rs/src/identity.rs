use crate::xpkg::Result;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::{Display, Formatter};
use std::path::PathBuf;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstanceId {
    Package {
        scope: Option<String>,
        name: String,
        build_id: String,
    },
    System {
        scope: Option<String>,
        name: String,
    },
}

fn valid_name(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || "._-".contains(character)
        })
        && value
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
}

fn valid_build_id(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
        && value
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_lowercase() || character.is_ascii_digit())
}

impl InstanceId {
    pub fn parse(value: &str) -> Result<Self> {
        let mut scopes = value.split('/');
        let first = scopes.next().unwrap_or_default();
        let second = scopes.next();
        let (scope, tail) = match (first, second, scopes.next()) {
            (_, None, _) => (None, first),
            (scope, Some(tail), None) if valid_name(scope) => (Some(scope.to_string()), tail),
            _ => return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("非法实例 ID: {}", value)),
        };
        if tail.split(':').count() != 2 {
            return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("非法实例 ID: {}", value));
        }
        let (provider, remainder) = tail.split_once(':').unwrap();
        if !valid_name(remainder.split('#').next().unwrap_or_default()) {
            return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("非法实例 ID: {}", value));
        }
        match provider {
            "package" => {
                let mut parts = remainder.split('#');
                let name = parts.next().unwrap_or_default();
                let build_id = parts.next().unwrap_or_default();
                if parts.next().is_some() || !valid_name(name) || !valid_build_id(build_id) {
                    return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("非法 package 实例 ID: {}", value));
                }
                Ok(Self::Package {
                    scope,
                    name: name.to_string(),
                    build_id: build_id.to_string(),
                })
            }
            "system" => {
                if remainder.contains('#') || !valid_name(remainder) {
                    return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("非法 system 实例 ID: {}", value));
                }
                Ok(Self::System {
                    scope,
                    name: remainder.to_string(),
                })
            }
            _ => crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("非法实例 provider: {}", value)),
        }
    }

    pub fn scope(&self) -> Option<&str> {
        match self {
            Self::Package { scope, .. } | Self::System { scope, .. } => scope.as_deref(),
        }
    }

    pub fn name(&self) -> &str {
        match self {
            Self::Package { name, .. } | Self::System { name, .. } => name,
        }
    }

    pub fn provider(&self) -> &str {
        match self {
            Self::Package { .. } => "package",
            Self::System { .. } => "system",
        }
    }

    pub fn build_id(&self) -> Option<&str> {
        match self {
            Self::Package { build_id, .. } => Some(build_id),
            Self::System { .. } => None,
        }
    }

    pub fn ledger_path(&self) -> Result<PathBuf> {
        let Self::Package {
            scope,
            name,
            build_id,
        } = self
        else {
            return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("system 绑定没有 zxp 文件账: {}", self));
        };
        let mut path = PathBuf::new();
        match scope {
            Some(scope) => {
                path.push("instances");
                path.push(scope);
            }
            None => path.push("shared"),
        }
        Ok(path
            .join("package")
            .join(name)
            .join(format!("{}.json", build_id)))
    }

    pub fn hook_path(&self) -> Result<PathBuf> {
        let Self::Package {
            scope,
            name,
            build_id,
        } = self
        else {
            return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("system 绑定没有 package hooks: {}", self));
        };
        let mut path = PathBuf::new();
        if let Some(scope) = scope {
            path.push(scope);
        }
        Ok(path.join("package").join(name).join(build_id))
    }

    pub fn validate_fields(
        &self,
        provider: &str,
        name: &str,
        scope: Option<&str>,
        build_id: Option<&str>,
    ) -> Result<()> {
        if self.provider() != provider
            || self.name() != name
            || self.scope() != scope
            || self.build_id() != build_id
        {
            return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("实例键与值的身份不一致: {}", self));
        }
        Ok(())
    }
}

impl Display for InstanceId {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        if let Some(scope) = self.scope() {
            write!(formatter, "{}/", scope)?;
        }
        write!(formatter, "{}:{}", self.provider(), self.name())?;
        if let Some(build_id) = self.build_id() {
            write!(formatter, "#{}", build_id)?;
        }
        Ok(())
    }
}

impl FromStr for InstanceId {
    type Err = crate::xpkg::XpkgError;

    fn from_str(value: &str) -> Result<Self> {
        Self::parse(value)
    }
}

impl Serialize for InstanceId {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for InstanceId {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct PackageRelativePath(String);

impl PackageRelativePath {
    pub fn parse(value: &str) -> Result<Self> {
        crate::xpkg::validate_payload_path(value)?;
        if value.chars().any(|character| character.is_control()) {
            return crate::xpkg::err_categorized("E_IDENTITY_INVALID", "identity", format!("包内路径包含控制字符: {:?}", value));
        }
        Ok(Self(value.to_string()))
    }
}

/// 将实例 ID 投影为安全的单级文件名（apply/stage 共用）。
pub(crate) fn safe_name(instance_id: &str) -> String {
    instance_id
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instance_identity_is_strict() {
        for valid in [
            "package:app#default",
            "project_a/package:fmt#release-shared-glibc",
            "system:protobuf",
            "project_a/system:protobuf",
        ] {
            let parsed = InstanceId::parse(valid).unwrap();
            assert_eq!(parsed.to_string(), valid);
        }
        for invalid in [
            "package:app",
            "system:protobuf#default",
            "a/b/package:fmt#default",
            "../../../../outside/package:app#default",
            "unknown:app#default",
            "package:/tmp#default",
        ] {
            assert!(InstanceId::parse(invalid).is_err(), "accepted {invalid}");
        }
    }

    #[test]
    fn package_paths_cannot_escape() {
        for invalid in [
            "../outside",
            "/tmp/outside",
            "lib/../../outside",
            "lib\\fmt",
            ".xpn/state",
        ] {
            assert!(PackageRelativePath::parse(invalid).is_err());
        }
        assert!(PackageRelativePath::parse("lib/libfmt.so.9").is_ok());
    }
}
