//! 4.0.0 分离签名：签名主体 + 信封 + 设备侧信任策略。
//!
//! W2-R1：签名策略只作用于密码学验证得到的实际签名者；subject.key_id 仅用于
//! 一致性比对，不能作为撤销/白名单/XPN_KEY_ID 的输入。

use crate::xpkg::{self, Result, XpkgError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub const SIGN_SPEC: &str = "xpn/4";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignatureSubject {
    pub spec: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub media_sha256: String,
    /// PD-005/AD-036：签名必须覆盖部署身份，验证侧与契约逐字比对。
    pub deployment_id: String,
    pub key_id: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SignatureEnvelope {
    pub spec: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub subject: SignatureSubject,
    pub algorithm: String,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct Policy {
    pub mode: String,
    pub key_ids: Vec<String>,
    pub max_age_days: Option<u64>,
    pub revoked_key_ids: Vec<String>,
    pub algorithms: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            mode: "none".to_string(),
            key_ids: Vec::new(),
            max_age_days: None,
            revoked_key_ids: Vec::new(),
            algorithms: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct TrustSource {
    pub kind: String,
    pub path: Option<PathBuf>,
    pub file_sha256: Option<String>,
    pub explicit_none: bool,
    pub acknowledged_by: Option<String>,
    pub acknowledged_at: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Trust {
    pub signature: Policy,
    pub plan_signature: Policy,
    pub source: TrustSource,
}

fn policy_document(policy: &Policy) -> Value {
    let mut value = json!({
        "mode": policy.mode,
        "key_ids": policy.key_ids,
        "revoked_key_ids": policy.revoked_key_ids,
        "algorithms": policy.algorithms,
    });
    if let Some(days) = policy.max_age_days {
        value["max_age_days"] = json!(days);
    }
    value
}

impl Trust {
    /// 实际生效的信任策略与审计来源，用于 operation/result/history 落盘。
    pub fn audit_document(&self) -> Value {
        let signature_policy = policy_document(&self.signature);
        let plan_policy = policy_document(&self.plan_signature);
        let mut value = json!({
            "spec": SIGN_SPEC,
            "mode": self.signature.mode,
            "plan_signature_mode": self.plan_signature.mode,
            "signature_policy": signature_policy,
            "plan_signature_policy": plan_policy,
            "source": if self.source.kind.is_empty() { "default" } else { self.source.kind.as_str() },
            "explicit": !self.source.kind.is_empty() && self.source.kind != "default",
        });
        value["policy_sha256"] = json!(crate::action::canonical_json_sha256(&json!({
            "signature": value["signature_policy"],
            "plan_signature": value["plan_signature_policy"],
        })));
        if let Some(path) = &self.source.path {
            value["path"] = json!(path.to_string_lossy());
        }
        if let Some(digest) = &self.source.file_sha256 {
            value["file_sha256"] = json!(digest);
        }
        if let Some(by) = &self.source.acknowledged_by {
            value["acknowledged_by"] = json!(by);
        }
        if let Some(at) = &self.source.acknowledged_at {
            value["acknowledged_at"] = json!(at);
        }
        if let Some(reason) = &self.source.reason {
            value["reason"] = json!(reason);
        }
        if self.signature.mode == "none" {
            value["warning"] = json!(
                if self.source.explicit_none {
                    "signature verification disabled by trusted configuration (mode=none)"
                } else {
                    "signature verification disabled by default policy (mode=none)"
                }
            );
        }
        value
    }
}

fn warn_explicit_none_once(trust: &Trust) {
    use std::sync::atomic::{AtomicBool, Ordering};
    static WARNED: AtomicBool = AtomicBool::new(false);
    if !trust.source.explicit_none || WARNED.swap(true, Ordering::Relaxed) {
        return;
    }
    let by = trust.source.acknowledged_by.as_deref().unwrap_or("?");
    let reason = trust.source.reason.as_deref().unwrap_or("?");
    eprintln!(
        "警告: 签名验证已通过受信任配置显式禁用 (mode=none, acknowledged_by={}, reason={})",
        by, reason
    );
}

fn validate_security_file(path: &Path, role: &str, require_root: bool) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let metadata = std::fs::symlink_metadata(path).map_err(|e| {
        xpkg::coded_err(
            "E_TRUST_INSECURE",
            "trust",
            None,
            format!("{} {}: {}", role, path.display(), e),
        )
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(xpkg::coded_err(
            "E_TRUST_INSECURE",
            "trust",
            None,
            format!(
                "{} 必须是普通文件且不得为符号链接: {}",
                role,
                path.display()
            ),
        ));
    }
    let effective_uid = unsafe { libc::geteuid() };
    let expected_uid = if require_root || effective_uid == 0 {
        0
    } else {
        effective_uid
    };
    if metadata.uid() != expected_uid {
        return Err(xpkg::coded_err(
            "E_TRUST_INSECURE",
            "trust",
            None,
            format!("{}  owner={} 必须为 {}", role, metadata.uid(), expected_uid),
        ));
    }
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(xpkg::coded_err(
            "E_TRUST_INSECURE",
            "trust",
            None,
            format!(
                "{} 不得 group/world 可写: {} mode={:o}",
                role,
                path.display(),
                metadata.permissions().mode() & 0o777
            ),
        ));
    }
    Ok(())
}

/// 默认签名策略：`none`（IOD-001）；plan_signature 默认 `none`。
/// 没有 trust 文件时允许无签名介质，verify 对合法介质输出 `status=verified`（V-DEC-02）；带签名介质仍必须验证通过。
pub fn load_trust(path: Option<&Path>) -> Result<Trust> {
    let mut trust = Trust::default();
    trust.source = TrustSource {
        kind: "default".to_string(),
        ..TrustSource::default()
    };
    let explicit_arg = path.is_some();
    let path = match path {
        Some(path) => Some(path.to_path_buf()),
        None => {
            let default = PathBuf::from(
                std::env::var("XPN_TRUST").unwrap_or_else(|_| "/etc/xpn/trust.json".to_string()),
            );
            if default.is_file() {
                Some(default)
            } else {
                None
            }
        }
    };
    let Some(path) = path else {
        return Ok(trust);
    };
    if !path.is_file() {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("信任策略不存在: {}", path.display()));
    }
    validate_security_file(&path, "trust.json", false)?;
    let (value, bytes) =
        crate::json_io::read_strict_json_and_bytes_for(&path, "E_SIGN_FAILED", "trust")?;
    const REMOVED: [&str; 3] = [
        "keyring",
        "minisign_public_key",
        "plan_operator_keyring",
    ];
    if let Some(field) = find_removed_key(&value, "", &REMOVED) {
        return Err(trust_reject(
            Some(&field),
            format!("trust.json 包含未知字段或已移除字段: {}", field),
        ));
    }
    if value["spec"].as_str() != Some(SIGN_SPEC) || value["type"] != "trust" {
        return Err(trust_reject(
            Some("spec"),
            "trust.json 的 spec/type 必须为 xpn/4 trust",
        ));
    }
    const ALLOWED: [&str; 8] = [
        "spec",
        "type",
        "signature",
        "plan_signature",
        "revoked_key_ids",
        "acknowledged_by",
        "acknowledged_at",
        "reason",
    ];
    if let Some(field) = value.as_object().and_then(|object| {
        object
            .keys()
            .find(|field| !ALLOWED.contains(&field.as_str()))
    }) {
        return Err(trust_reject(
            Some(field),
            format!("trust.json 包含未知字段: {}", field),
        ));
    }
    let explicit_none = value
        .get("signature")
        .and_then(|policy| policy.get("mode"))
        .and_then(Value::as_str)
        == Some("none")
        || value
            .get("plan_signature")
            .and_then(|policy| policy.get("mode"))
            .and_then(Value::as_str)
            == Some("none");
    if let Some(policy) = value.get("signature") {
        trust.signature = parse_policy(policy, "none", "/signature")?;
    } else {
        trust.signature.mode = "none".to_string();
    }
    if let Some(policy) = value.get("plan_signature") {
        trust.plan_signature = parse_policy(policy, "none", "/plan_signature")?;
    }
    let revoked = string_array(&value, "revoked_key_ids")?;
    trust.signature.revoked_key_ids.extend(revoked.clone());
    trust.plan_signature.revoked_key_ids.extend(revoked);
    let acknowledged = ["acknowledged_by", "acknowledged_at", "reason"]
        .iter()
        .all(|field| value[*field].as_str().is_some_and(|text| !text.is_empty()));
    if explicit_none && !acknowledged {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", 
            "签名策略 mode=none 必须显式提供 acknowledged_by/acknowledged_at/reason".to_string(),
        );
    }
    if explicit_none {
        if !xpkg::is_utc_iso8601(value["acknowledged_at"].as_str().unwrap_or("")) {
            return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "acknowledged_at 必须是 UTC RFC3339 时间");
        }
        validate_security_file(&path, "mode=none trust.json", true)?;
    }
    trust.source = TrustSource {
        kind: if explicit_arg { "explicit_file" } else { "trust_file" }.to_string(),
        path: Some(path.clone()),
        file_sha256: Some(xpkg::sha256_bytes(&bytes)),
        explicit_none,
        acknowledged_by: value["acknowledged_by"].as_str().map(str::to_string),
        acknowledged_at: value["acknowledged_at"].as_str().map(str::to_string),
        reason: value["reason"].as_str().map(str::to_string),
    };
    warn_explicit_none_once(&trust);
    Ok(trust)
}

fn trust_reject(field: Option<&str>, message: impl Into<String>) -> xpkg::XpkgError {
    xpkg::coded_err("E_TRUSTGATE_REJECT", "trust", field, message)
}

fn find_removed_key(value: &Value, prefix: &str, removed: &[&str]) -> Option<String> {
    let object = value.as_object()?;
    for (key, child) in object {
        if removed.contains(&key.as_str()) {
            return Some(if prefix.is_empty() {
                key.clone()
            } else {
                format!("{}/{}", prefix, key)
            });
        }
        let path = if prefix.is_empty() {
            format!("/{}", key)
        } else {
            format!("{}/{}", prefix, key)
        };
        if let Some(found) = find_removed_key(child, &path, removed) {
            return Some(found);
        }
    }
    None
}

fn parse_policy(value: &Value, default_mode: &str, base_path: &str) -> Result<Policy> {
    let object = value
        .as_object()
        .ok_or_else(|| trust_reject(Some(base_path), "信任策略必须是对象"))?;
    // W2-R1/REV-006：revoked_key_ids 只能位于 trust 顶层；嵌套字段必须拒绝，
    // 不能接受后静默丢弃。
    const ALLOWED: [&str; 4] = [
        "mode",
        "key_ids",
        "max_age_days",
        "algorithms",
    ];
    if let Some(field) = object
        .keys()
        .find(|field| !ALLOWED.contains(&field.as_str()))
    {
        return Err(trust_reject(
            Some(&format!("{}/{}", base_path, field)),
            format!("信任策略包含未知字段: {}", field),
        ));
    }
    let mode = match value.get("mode") {
        None | Some(Value::Null) => default_mode.to_string(),
        Some(Value::String(mode)) => mode.clone(),
        Some(_) => return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名策略 mode 必须是字符串".to_string()),
    };
    if !["required", "optional", "none"].contains(&mode.as_str()) {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("签名策略 mode 非法: {}", mode));
    }
    let key_ids = string_array(value, "key_ids")?;
    let algorithms = string_array(value, "algorithms")?;
    for algorithm in &algorithms {
        if !["minisign", "pgp"].contains(&algorithm.as_str()) {
            return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("签名算法非法: {}", algorithm));
        }
    }
    let max_age_days = match value.get("max_age_days") {
        None | Some(Value::Null) => None,
        Some(Value::Number(number)) => Some(
            number
                .as_u64()
                .ok_or_else(|| xpkg::XpkgError::new_categorized("E_SIGN_FAILED", "trust", "max_age_days 必须是非负整数".to_string()))?,
        ),
        Some(_) => return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "max_age_days 必须是非负整数".to_string()),
    };
    Ok(Policy {
        mode,
        key_ids,
        max_age_days,
        revoked_key_ids: Vec::new(),
        algorithms,
    })
}

fn string_array(value: &Value, field: &str) -> Result<Vec<String>> {
    match value.get(field) {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|text| !text.is_empty())
                    .map(str::to_string)
                    .ok_or_else(|| XpkgError::new_categorized("E_SIGN_FAILED", "trust", format!("{} 必须是非空字符串数组", field)))
            })
            .collect(),
        Some(_) => crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("{} 必须是字符串数组", field)),
    }
}

pub fn canonical_subject(subject: &SignatureSubject) -> Result<String> {
    let value = serde_json::to_value(subject)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("签名主体序列化失败: {}", e)))?;
    serde_json::to_string(&value).map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("签名主体序列化失败: {}", e)))
}

fn canonical_plan_subject(subject: &PlanSignatureSubject) -> Result<String> {
    serde_json::to_string(
        &serde_json::to_value(subject).map_err(|e| xpkg::XpkgError::from_io_error("E_SIGN_FAILED", "trust", &e))?,
    )
    .map_err(|e| xpkg::XpkgError::from_io_error("E_SIGN_FAILED", "trust", &e))
}

pub fn verify_media(xpse: &Path, envelope: &Value, trust: &Trust) -> Result<Value> {
    let envelope: SignatureEnvelope = serde_json::from_value(envelope.clone()).map_err(|e| {
        xpkg::XpkgError::new_categorized("E_SIGN_FAILED", "trust", format!(
            "签名信封非法（created_at/expires_at 必须是 RFC3339 时间字符串）: {}",
            e
        ))
    })?;
    if envelope.spec != SIGN_SPEC || envelope.kind != "signature" {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名信封 spec/type 必须为 xpn/4 signature".to_string());
    }
    let subject = &envelope.subject;
    if subject.spec != SIGN_SPEC || subject.kind != "signature-subject" {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名主体 spec/type 非法".to_string());
    }
    // 先验签：任何 subject 字段在签名验证前都不可信。
    let text = canonical_subject(subject)?;
    let signer = verify_bytes(text.as_bytes(), &envelope.signature, &envelope.algorithm)?;
    check_policy(
        &trust.signature,
        &envelope.algorithm,
        &subject.key_id,
        &signer,
        subject.revoked,
        &subject.created_at,
        subject.expires_at.as_deref(),
    )?;
    // REV-004：空摘要不得跳过绑定。
    validate_media_digest(&subject.media_sha256)?;
    let actual = xpkg::sha256_file(xpse)?;
    if actual != subject.media_sha256 {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名 media_sha256 与介质不符".to_string());
    }
    // AD-036：签署的部署身份必须与介质内 contract 一致。
    let contract_deployment_id = media_deployment_id(xpse)?;
    if subject.deployment_id != contract_deployment_id {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!(
            "签名 subject.deployment_id 与契约不符: 声称 {} 实际 {}",
            subject.deployment_id, contract_deployment_id
        ));
    }
    Ok(json!({
        "spec": SIGN_SPEC,
        "type": "signature-verification",
        "status": "verified",
        "key_id": signer.canonical_id(),
        "deployment_id": subject.deployment_id,
        "media_sha256": subject.media_sha256,
        "algorithm": envelope.algorithm,
    }))
}

/// 读取 xpse 内 `contract.json` 的部署身份；契约是签名覆盖部署身份的唯一来源。
pub fn media_deployment_id(xpse: &Path) -> Result<String> {
    let file = std::fs::File::open(xpse)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("无法读取 {}: {}", xpse.display(), e)))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("不是合法归档 {}: {}", xpse.display(), e)))?;
    let mut member = archive.by_name("contract.json").map_err(|_| {
        xpkg::XpkgError::trust_gate("介质缺少 contract.json；必须先执行 xpn contract（AD-001）")
    })?;
    let data = xpkg::read_member_limited(&mut member, xpkg::MAX_METADATA_SIZE)?;
    let contract_value = crate::json_io::parse_strict_json(&data, "contract.json")
        .map_err(|e| xpkg::XpkgError::new_categorized("E_SIGN_FAILED", "trust", e))?;
    let contract: crate::contract::Contract = serde_json::from_value(contract_value)
        .map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("contract.json 非法: {}", e)))?;
    contract.validate()?;
    crate::contract::validate_deployment_id(&contract.deployment_id)?;
    Ok(contract.deployment_id)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlanSignatureSubject {
    pub spec: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub plan_digest: String,
    pub install_root: String,
    pub deployment_id: String,
    pub state_revision: u64,
    pub state_sha256: String,
    pub key_id: String,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<String>,
    pub revoked: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PlanSignatureEnvelope {
    pub spec: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub subject: PlanSignatureSubject,
    pub algorithm: String,
    pub signature: String,
}

pub fn verify_plan(plan_path: &Path, envelope: &Value, trust: &Trust) -> Result<Value> {
    let envelope: PlanSignatureEnvelope = serde_json::from_value(envelope.clone())
        .map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("计划签名信封非法: {}", e)))?;
    if envelope.spec != SIGN_SPEC || envelope.kind != "plan-signature" {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "计划签名信封 spec/type 非法".to_string());
    }
    let plan: Value =
        crate::json_io::read_strict_json_for(plan_path, "E_SIGN_FAILED", "trust")?;
    let subject = &envelope.subject;
    if subject.spec != SIGN_SPEC || subject.kind != "plan-signature-subject" {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "计划签名主体 spec/type 非法".to_string());
    }
    // 先验签，再相信 subject 与 plan 的绑定字段。
    let text = canonical_plan_subject(subject)?;
    let signer = verify_bytes(text.as_bytes(), &envelope.signature, &envelope.algorithm)?;
    if plan["plan_digest"].as_str() != Some(subject.plan_digest.as_str())
        || plan["install_root"].as_str() != Some(subject.install_root.as_str())
        || plan["deployment_id"].as_str() != Some(subject.deployment_id.as_str())
        || plan["preconditions"]["state_revision"].as_u64() != Some(subject.state_revision)
        || plan["preconditions"]["state_sha256"].as_str() != Some(subject.state_sha256.as_str())
    {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "计划签名主体与计划内容不符".to_string());
    }
    check_policy(
        &trust.plan_signature,
        &envelope.algorithm,
        &subject.key_id,
        &signer,
        subject.revoked,
        &subject.created_at,
        subject.expires_at.as_deref(),
    )?;
    Ok(json!({
        "spec": SIGN_SPEC,
        "type": "plan-signature-verification",
        "status": "verified",
        "key_id": signer.canonical_id(),
        "plan_digest": subject.plan_digest,
    }))
}

/// 由密码学验证结果确定的签名者身份。
#[derive(Debug, Clone)]
struct VerifiedSigner {
    /// PGP：VALIDSIG 的签名（子）密钥指纹；minisign：keynum（16 位大写 hex）。
    signing: String,
    /// PGP：VALIDSIG 的主密钥指纹（可选）。
    primary: Option<String>,
}

impl VerifiedSigner {
    fn canonical_id(&self) -> &str {
        &self.signing
    }

    fn matches(&self, candidate: &str) -> bool {
        identity_matches(&self.signing, candidate)
            || self
                .primary
                .as_deref()
                .is_some_and(|primary| identity_matches(primary, candidate))
    }
}

fn normalize_identity(raw: &str) -> Option<String> {
    let mut text = raw.trim();
    if text.starts_with("0x") || text.starts_with("0X") {
        text = &text[2..];
    }
    let mut normalized = String::new();
    for character in text.chars() {
        if character.is_whitespace() || character == ':' {
            continue;
        }
        if !character.is_ascii_hexdigit() {
            return None;
        }
        normalized.push(character.to_ascii_uppercase());
    }
    match normalized.len() {
        16 | 40 | 64 => Some(normalized),
        _ => None,
    }
}

/// actual 为验证得到的身份（全指纹或 minisign keynum）；
/// candidate 可写为全指纹、long key id、带 0x/空格/冒号的形式。
fn identity_matches(actual: &str, candidate: &str) -> bool {
    let (Some(actual), Some(candidate)) =
        (normalize_identity(actual), normalize_identity(candidate))
    else {
        return false;
    };
    if actual == candidate {
        return true;
    }
    if candidate.len() == 16 && actual.len() > 16 {
        return actual.ends_with(&candidate);
    }
    if actual.len() == 16 && candidate.len() > 16 {
        return candidate.ends_with(&actual);
    }
    false
}

fn verify_bytes(text: &[u8], signature: &str, algorithm: &str) -> Result<VerifiedSigner> {
    let temp = tempfile::tempdir().map_err(|e| xpkg::XpkgError::from_io_error("E_SIGN_FAILED", "trust", &e))?;
    let input = temp.path().join("subject");
    let signature_path = temp.path().join("signature");
    std::fs::write(&input, text).map_err(|e| xpkg::XpkgError::from_io_error("E_SIGN_FAILED", "trust", &e))?;
    std::fs::write(&signature_path, signature).map_err(|e| xpkg::XpkgError::from_io_error("E_SIGN_FAILED", "trust", &e))?;
    match algorithm {
        "minisign" => verify_minisign(&input, &signature_path, signature),
        "pgp" => verify_pgp(&input, &signature_path),
        other => crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("不支持的签名算法: {}", other)),
    }
}

fn verify_pgp(input: &Path, signature_path: &Path) -> Result<VerifiedSigner> {
    let mut command = std::process::Command::new("gpg");
    command.args(["--batch", "--no-tty", "--status-fd", "1"]);
    if let Ok(keyring) = std::env::var("XPN_KEYRING") {
        if !keyring.is_empty() {
            validate_security_file(Path::new(&keyring), "XPN_KEYRING", false)?;
            command
                .arg("--no-default-keyring")
                .arg("--keyring")
                .arg(keyring);
        }
    }
    let output = command
        .arg("--verify")
        .arg(signature_path)
        .arg(input)
        .output()
        .map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("无法执行 gpg: {}", e)))?;
    if !output.status.success() {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名验证失败或签名者不可信".to_string());
    }
    let status_text = String::from_utf8_lossy(&output.stdout);
    let mut fingerprints = Vec::new();
    let mut bad = false;
    for line in status_text.lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("[GNUPG:]") else {
            continue;
        };
        let mut fields = rest.split_whitespace();
        let Some(tag) = fields.next() else {
            continue;
        };
        match tag {
            "VALIDSIG" => {
                let fields: Vec<&str> = fields.collect();
                let Some(signing) = fields.first().filter(|value| !value.is_empty()) else {
                    return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "GPG 验证成功但签名者指纹为空".to_string());
                };
                let Some(signing) = normalize_identity(signing) else {
                    return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "GPG 验证成功但签名者指纹非法".to_string());
                };
                let primary = fields
                    .get(9)
                    .filter(|value| !value.is_empty())
                    .and_then(|value| normalize_identity(value));
                fingerprints.push((signing, primary));
            }
            "BADSIG" | "ERRSIG" | "EXPSIG" | "EXPKEYSIG" | "REVKEYSIG" | "NO_PUBKEY"
            | "FAILURE" => bad = true,
            _ => {}
        }
    }
    if bad {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名验证失败或签名者不可信".to_string());
    }
    if fingerprints.len() != 1 {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!(
            "GPG 验证成功但无法确定唯一签名者（{} 个 VALIDSIG）",
            fingerprints.len()
        ));
    }
    let (signing, primary) = fingerprints.pop().expect("length checked");
    Ok(VerifiedSigner { signing, primary })
}

fn verify_minisign(
    input: &Path,
    signature_path: &Path,
    signature_text: &str,
) -> Result<VerifiedSigner> {
    let public = std::env::var("XPN_PUBLIC_KEY")
        .map_err(|_| xpkg::XpkgError::new_categorized("E_SIGN_FAILED", "trust", "minisign 验证需要 XPN_PUBLIC_KEY".to_string()))?;
    let public_text = if Path::new(&public).is_file() {
        validate_security_file(Path::new(&public), "XPN_PUBLIC_KEY", false)?;
        std::fs::read_to_string(&public)
            .map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("无法读取 minisign 公钥: {}", e)))?
    } else {
        public
    };
    let public_keynum = minisign_keynum(&public_text)?;
    let signature_keynum = minisign_keynum(signature_text)?;
    if public_keynum != signature_keynum {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!(
            "minisign 签名 key number 与公钥不符: 签名 {} 公钥 {}",
            signature_keynum, public_keynum
        ));
    }
    // W2-R2/REV-007：minisign 的 `-P` 只接受纯 base64 公钥，不能传带注释行的文件文本。
    let public_payload = minisign_payload(&public_text)?;
    let output = std::process::Command::new("minisign")
        .arg("-Vm")
        .arg(input)
        .arg("-x")
        .arg(signature_path)
        .arg("-P")
        .arg(&public_payload)
        .output()
        .map_err(|e| xpkg::XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("无法执行 minisign: {}", e)))?;
    if !output.status.success() {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "minisign 签名验证失败".to_string());
    }
    Ok(VerifiedSigner {
        signing: public_keynum,
        primary: None,
    })
}

/// 提取 minisign 公钥/签名文件的第一个 base64 载荷（跳过注释行）。
fn minisign_payload(text: &str) -> Result<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("untrusted comment:")
            || line.starts_with("trusted comment:")
        {
            continue;
        }
        if base64_decode(line).is_ok() {
            return Ok(line.to_string());
        }
    }
    crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "无法从 minisign 密钥/签名中解析 base64 载荷".to_string())
}

fn minisign_keynum(text: &str) -> Result<String> {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with("untrusted comment:")
            || line.starts_with("trusted comment:")
        {
            continue;
        }
        if let Ok(bytes) = base64_decode(line) {
            if bytes.len() >= 10 {
                return Ok(hex_upper(&bytes[2..10]));
            }
        }
    }
    crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "无法从 minisign 密钥/签名中解析 key number".to_string())
}

fn base64_decode(text: &str) -> Result<Vec<u8>> {
    let mut output = Vec::new();
    let mut accumulator = 0u32;
    let mut bits = 0u32;
    for character in text.chars() {
        if character.is_whitespace() {
            continue;
        }
        if character == '=' {
            break;
        }
        let value = match character {
            'A'..='Z' => character as u32 - 'A' as u32,
            'a'..='z' => character as u32 - 'a' as u32 + 26,
            '0'..='9' => character as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            _ => return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "minisign base64 非法".to_string()),
        };
        accumulator = (accumulator << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push(((accumulator >> bits) & 0xff) as u8);
        }
    }
    Ok(output)
}

fn hex_upper(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::new();
    for byte in bytes {
        let _ = write!(text, "{:02X}", byte);
    }
    text
}

fn check_policy(
    policy: &Policy,
    algorithm: &str,
    claimed_key_id: &str,
    signer: &VerifiedSigner,
    subject_revoked: bool,
    created_at: &str,
    expires_at: Option<&str>,
) -> Result<()> {
    if subject_revoked {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名密钥已撤销".to_string());
    }
    if claimed_key_id.is_empty() {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名 key_id 不能为空".to_string());
    }
    if !signer.matches(claimed_key_id) {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!(
            "签名 key_id 与实际签名者不符: 声称 {} 实际 {}",
            claimed_key_id,
            signer.canonical_id()
        ));
    }
    if policy
        .revoked_key_ids
        .iter()
        .any(|key_id| signer.matches(key_id))
    {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("签名密钥已被撤销: {}", signer.canonical_id()));
    }
    if !policy.key_ids.is_empty() && !policy.key_ids.iter().any(|key_id| signer.matches(key_id)) {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名 key_id 不受信任".to_string());
    }
    if !policy.algorithms.is_empty()
        && !policy.algorithms.iter().any(|allowed| allowed == algorithm)
    {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("签名算法不受信任: {}", algorithm));
    }
    if let Ok(expected) = std::env::var("XPN_KEY_ID") {
        if !expected.is_empty() && !signer.matches(&expected) {
            return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名 key_id 不受当前信任策略接受".to_string());
        }
    }
    let now = now_timestamp()?;
    validate_time_window(
        created_at,
        expires_at,
        &policy.mode,
        policy.max_age_days,
        now,
    )
}

fn validate_media_digest(digest: &str) -> Result<()> {
    let valid = digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if valid {
        Ok(())
    } else {
        crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名 media_sha256 必须是 64 位小写 sha256".to_string())
    }
}

fn validate_time_window(
    created_at: &str,
    expires_at: Option<&str>,
    mode: &str,
    max_age_days: Option<u64>,
    now: i64,
) -> Result<()> {
    let created = parse_timestamp(created_at)
        .map_err(|_| XpkgError::new_categorized("E_SIGN_FAILED", "trust", format!("签名 created_at 非法: {}", created_at)))?;
    let expires = match expires_at {
        Some(text) if !text.is_empty() => Some(
            parse_timestamp(text)
                .map_err(|_| XpkgError::new_categorized("E_SIGN_FAILED", "trust", format!("签名 expires_at 非法: {}", text)))?,
        ),
        Some(_) => return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名 expires_at 非法: 空字符串".to_string()),
        None => None,
    };
    if mode == "required" && expires.is_none() {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名缺少必填字段 expires_at（required 策略）".to_string());
    }
    if let Some(expires) = expires {
        if now >= expires {
            return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名已过期".to_string());
        }
        if expires <= created {
            return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名 expires_at 必须晚于 created_at".to_string());
        }
    }
    if now < created - 300 {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名 created_at 晚于本机时钟，拒绝时钟回退".to_string());
    }
    if let Some(days) = max_age_days {
        if now - created > days as i64 * 86_400 {
            return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", "签名已超过信任策略允许的最大年龄".to_string());
        }
    }
    Ok(())
}

fn now_timestamp() -> Result<i64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| XpkgError::io_categorized("E_SIGN_FAILED", "trust", &e, format!("系统时间异常: {}", e)))?;
    Ok(now.as_secs() as i64)
}

fn validate_timestamp_text(text: &str) -> Result<()> {
    let bytes = text.as_bytes();
    let digit = |index: usize| bytes.get(index).is_some_and(u8::is_ascii_digit);
    let valid = bytes.len() == 20
        && (0..4).all(digit)
        && bytes[4] == b'-'
        && (5..7).all(digit)
        && bytes[7] == b'-'
        && (8..10).all(digit)
        && bytes[10] == b'T'
        && (11..13).all(digit)
        && bytes[13] == b':'
        && (14..16).all(digit)
        && bytes[16] == b':'
        && (17..19).all(digit)
        && bytes[19] == b'Z';
    if valid {
        Ok(())
    } else {
        crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("时间非法: {}", text))
    }
}

/// 严格 RFC3339（`YYYY-MM-DDTHH:MM:SSZ`）内部解析；不依赖宿主 `date`。
fn parse_timestamp(text: &str) -> Result<i64> {
    validate_timestamp_text(text)?;
    let number = |start: usize, end: usize| -> i64 {
        text[start..end]
            .parse::<i64>()
            .expect("shape validated as digits")
    };
    let year = number(0, 4);
    let month = number(5, 7);
    let day = number(8, 10);
    let hour = number(11, 13);
    let minute = number(14, 16);
    let second = number(17, 19);
    if !(1..=12).contains(&month) {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("时间非法: {}", text));
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => unreachable!(),
    };
    if !(1..=days_in_month).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return crate::xpkg::err_categorized("E_SIGN_FAILED", "trust", format!("时间非法: {}", text));
    }
    Ok(civil_days((year, month, day)) * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn civil_days((year, month, day): (i64, i64, i64)) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let month_prime = (month + 9) % 12;
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

pub fn read_envelope(path: &Path) -> Result<Value> {
    crate::json_io::read_strict_json_for(path, "E_SIGN_FAILED", "trust")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_trust_mode_is_none() {
        let trust = Trust::default();
        assert_eq!(trust.signature.mode, "none");
        assert_eq!(trust.plan_signature.mode, "none");
    }
}
