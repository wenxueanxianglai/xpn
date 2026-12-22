use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::{Map, Value};
use std::io::Read;
use std::path::Path;

pub(crate) const MAX_JSON_DOCUMENT_SIZE: u64 = 64 * 1024 * 1024;

struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StrictVisitor {
            path: String,
        }
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("strict JSON without duplicate object keys")
            }

            fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Bool(value)))
            }
            fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(value.into())))
            }
            fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Number(value.into())))
            }
            fn visit_f64<E>(self, value: f64) -> std::result::Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                serde_json::Number::from_f64(value)
                    .map(Value::Number)
                    .map(StrictValue)
                    .ok_or_else(|| E::custom("非法浮点数"))
            }
            fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value.to_string())))
            }
            fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::String(value)))
            }
            fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_some<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                Deserialize::deserialize(deserializer)
            }
            fn visit_seq<A>(self, mut sequence: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: SeqAccess<'de>,
            {
                let mut values = Vec::new();
                let mut index = 0;
                while let Some(value) = sequence.next_element_seed(StrictSeed {
                    path: format!("{}[{}]", self.path, index),
                })? {
                    values.push(value.0);
                    index += 1;
                }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A>(self, mut input: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut object = Map::new();
                while let Some(key) = input.next_key::<String>()? {
                    if object.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!(
                            "重复 JSON 字段: {}.{}",
                            self.path, key
                        )));
                    }
                    let value = input.next_value_seed(StrictSeed {
                        path: format!("{}.{}", self.path, key),
                    })?;
                    object.insert(key, value.0);
                }
                Ok(StrictValue(Value::Object(object)))
            }
        }
        struct StrictSeed {
            path: String,
        }

        impl<'de> serde::de::DeserializeSeed<'de> for StrictSeed {
            type Value = StrictValue;

            fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
            where
                D: Deserializer<'de>,
            {
                deserializer.deserialize_any(StrictVisitor { path: self.path })
            }
        }

        deserializer.deserialize_any(StrictVisitor { path: "$".into() })
    }
}

pub(crate) fn parse_strict_json(bytes: &[u8], label: &str) -> std::result::Result<Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| format!("{} 不是合法 UTF-8", label))?;
    serde_json::from_str::<StrictValue>(text)
        .map(|value| value.0)
        .map_err(|error| format!("{} 解析失败: {}", label, error))
}

fn absolute_io_path(path: &Path) -> std::result::Result<std::path::PathBuf, String> {
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| format!("无法确定当前目录: {}", error))?
            .join(path)
    })
}

pub(crate) fn open_strict_regular(
    path: &Path,
    code: &str,
    category: &str,
) -> crate::xpkg::Result<std::fs::File> {
    use crate::xpkg::XpkgError;
    let path = absolute_io_path(path)
        .map_err(|message| XpkgError::new_categorized(code, category, message))?;
    let (root, resolved) = crate::pathguard::resolve_trusted_io_path(&path)?;
    crate::atomic_fs::open_file_readonly(&root, &resolved).map_err(|error| {
        if error.code == "E_PERMISSION_DENIED" {
            error
        } else {
            XpkgError::new_categorized(
                code,
                category,
                format!("无法安全读取 {}: {}", path.display(), error.message),
            )
            .fail_closed()
        }
    })
}

pub(crate) fn read_strict_json_and_bytes_for(
    path: &Path,
    code: &str,
    category: &str,
) -> crate::xpkg::Result<(Value, Vec<u8>)> {
    use crate::xpkg::XpkgError;
    let path = absolute_io_path(path)
        .map_err(|message| XpkgError::new_categorized(code, category, message))?;
    let file = open_strict_regular(&path, code, category)?;
    let mut bytes = Vec::new();
    file.take(MAX_JSON_DOCUMENT_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| XpkgError::from_io_error(code, category, &error))?;
    if bytes.len() as u64 > MAX_JSON_DOCUMENT_SIZE {
        return Err(XpkgError::new_categorized(
            code,
            category,
            format!(
                "{} 超过 JSON 文档大小上限 {} 字节",
                path.display(),
                MAX_JSON_DOCUMENT_SIZE
            ),
        )
        .fail_closed());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        XpkgError::new_categorized(
            code,
            category,
            format!("{} 不是合法 UTF-8", path.display()),
        )
        .fail_closed()
    })?;
    let value = serde_json::from_str::<StrictValue>(text)
        .map(|value| value.0)
        .map_err(|error| {
            XpkgError::new_categorized(
                code,
                category,
                format!("{} JSON 解析失败: {}", path.display(), error),
            )
            .fail_closed()
        })?;
    Ok((value, bytes))
}

pub(crate) fn read_strict_json_for(
    path: &Path,
    code: &str,
    category: &str,
) -> crate::xpkg::Result<Value> {
    read_strict_json_and_bytes_for(path, code, category).map(|(value, _)| value)
}

pub(crate) fn read_strict_json(path: &Path) -> std::result::Result<Value, String> {
    let path = absolute_io_path(path)?;
    let (root, resolved) = crate::pathguard::resolve_trusted_io_path(&path)
        .map_err(|error| format!("无法解析 {}: {}", path.display(), error))?;
    let file = crate::atomic_fs::open_file_readonly(&root, &resolved)
        .map_err(|error| format!("无法读取 {}: {}", path.display(), error))?;
    let mut bytes = Vec::new();
    file.take(MAX_JSON_DOCUMENT_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| format!("无法读取 {}: {}", path.display(), error))?;
    if bytes.len() as u64 > MAX_JSON_DOCUMENT_SIZE {
        return Err(format!(
            "{} 超过 JSON 文档大小上限 {} 字节",
            path.display(),
            MAX_JSON_DOCUMENT_SIZE
        ));
    }
    let text =
        std::str::from_utf8(&bytes).map_err(|_| format!("{} 不是合法 UTF-8", path.display()))?;
    serde_json::from_str::<StrictValue>(text)
        .map(|value| value.0)
        .map_err(|error| format!("Command JSON 解析失败: {}: {}", path.display(), error))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_json_reports_duplicate_nested_field_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("duplicate.json");
        std::fs::write(
            &path,
            r#"{"dependencies":{"base":[{"range":"0.1.0","range":"0.2.0"}]}}"#,
        )
        .unwrap();
        let error = read_strict_json(&path).unwrap_err();
        assert!(error.contains("重复 JSON 字段"));
        assert!(error.contains("$.dependencies.base[0].range"));
    }
}
