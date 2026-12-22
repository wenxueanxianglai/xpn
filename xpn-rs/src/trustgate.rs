//! 统一 TrustGate：未验证介质不得成为可信介质。
//!
//! 顺序（TRUSTGATE_ARCHITECTURE_INVARIANTS §3）：
//!   只读容器识别 → 版本检查 → 签名/信任策略 → 可信元数据 → 包级成员验证
//!
//! 门禁只读输入介质与临时目录；不接触 install_root、不取部署锁、不执行 recover。

use crate::contract::Contract;
use crate::index::{read_zxp_xpkg, source_package_path, validate_index_entry, IndexEntry};
use crate::sign::{self, Trust};
use crate::xpkg::{self, check_container_comment, sha256_file, Container, Result, XpkgError};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek};
use std::path::{Path, PathBuf};

fn gate<T>(result: Result<T>) -> Result<T> {
    result.map_err(XpkgError::trust_gate_error)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaKind {
    Xpse,
    Directory,
}

impl MediaKind {
    pub fn as_str(self) -> &'static str {
        match self {
            MediaKind::Xpse => "xpse",
            MediaKind::Directory => "dir",
        }
    }
}

/// AD-001/AD-036：4.0.0 只有一条带 contract 的部署路径。可信介质必须携带
/// `contract.deployment_id`；不存在 contract digest 或 legacy 共享作用域回退。
#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct VerifiedPackage {
    pub instance_id: String,
    pub file: String,
    pub path: PathBuf,
    pub sha256: String,
}

/// 只能由 `TrustGate::open` 构造；字段私有，外部模块无法伪造。
pub struct VerifiedMedia {
    kind: MediaKind,
    input: PathBuf,
    root: PathBuf,
    media_sha256: Option<String>,
    signature: Option<Value>,
    /// 已验证的签名信封。`signature()` 是验签审计结果；输出层需要
    /// `subject.expires_at` 等原始字段时只能用这里保存的信封，不能按输入路径
    /// 重建 sidecar（目录介质没有 `<dir>.xpse.sig`）。
    #[allow(dead_code)]
    envelope: Option<Value>,
    source_copy: Option<PathBuf>,
    contract: Option<Contract>,
    contract_sha256: Option<String>,
    packages: BTreeMap<String, VerifiedPackage>,
    deployment_key: String,
    trust: Trust,
    _temp: Option<tempfile::TempDir>,
}

impl VerifiedMedia {
    pub fn kind(&self) -> MediaKind {
        self.kind
    }

    pub fn input(&self) -> &Path {
        &self.input
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn media_sha256(&self) -> Option<&str> {
        self.media_sha256.as_deref()
    }

    pub fn signature(&self) -> Option<&Value> {
        self.signature.as_ref()
    }

    pub fn trust_audit(&self) -> Value {
        self.trust.audit_document()
    }

    /// 门禁阶段实际验过的签名信封（sidecar 原始内容）。
    #[allow(dead_code)]
    pub fn envelope(&self) -> Option<&Value> {
        self.envelope.as_ref()
    }

    /// 门禁阶段复制的 .xpse（来自私有临时目录），用于持久化审计副本。
    pub fn source_copy(&self) -> Option<&Path> {
        self.source_copy.as_deref()
    }

    pub fn contract(&self) -> Result<&Contract> {
        self.contract.as_ref().ok_or_else(|| {
            XpkgError::trust_gate("介质缺少 contract.json；4.0.0 安装/计划要求 contract")
        })
    }

    pub fn require_contract(&self) -> Result<&Contract> {
        self.contract()
    }

    pub fn contract_sha256(&self) -> Result<&str> {
        self.contract_sha256
            .as_deref()
            .ok_or_else(|| XpkgError::trust_gate("介质缺少 contract.json"))
    }

    /// AD-036/AD-044：deployment_id 是部署身份的唯一作用域。
    /// 门禁保证它非空且符合冻结 Schema 字符集。
    pub fn deployment_key(&self) -> &str {
        &self.deployment_key
    }

    pub fn package_path(&self, instance_id: &str) -> Result<&Path> {
        self.packages
            .get(instance_id)
            .map(|package| package.path.as_path())
            .ok_or_else(|| {
                XpkgError::trust_gate(format!("契约包未通过门禁验证或不存在: {}", instance_id))
            })
    }
}

pub struct TrustGate {
    trust: Trust,
}

impl TrustGate {
    pub fn from_env() -> Result<Self> {
        Self::with_trust_path(None)
    }

    pub fn with_trust_path(path: Option<&Path>) -> Result<Self> {
        Ok(Self {
            trust: sign::load_trust(path)?,
        })
    }

    /// 唯一可信介质入口。成功返回不可伪造的 `VerifiedMedia`。
    pub fn open(&self, input: &Path) -> Result<VerifiedMedia> {
        gate(self.open_inner(input))
    }

    fn open_inner(&self, input: &Path) -> Result<VerifiedMedia> {
        match std::fs::metadata(input) {
            Ok(metadata) if metadata.is_dir() => self.open_directory(input),
            Ok(metadata) if metadata.is_file() => self.open_xpse(input, MediaKind::Xpse),
            Ok(_) => crate::xpkg::err_categorized(
                "E_TRUSTGATE_FAILED",
                "trust",
                format!("介质类型非法: {}", input.display()),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                crate::xpkg::err_categorized(
                    "E_TRUSTGATE_FAILED",
                    "trust",
                    format!("介质不存在: {}", input.display()),
                )
            }
            Err(error) => {
                let message = format!("无法访问介质 {}: {}", input.display(), error);
                Err(XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &error).with_message(message))
            }
        }
    }

    fn open_directory(&self, input: &Path) -> Result<VerifiedMedia> {
        // 只读容器识别：先于签名与 contract 读取，旧/未知 zxp 立即拒绝。
        scan_directory_packages(input)?;
        let source = input.join("source").join("source.xpse");
        // M1-GATE-A-01：source.xpse 必须是介质内的普通文件。`is_file()` 会跟随
        // 符号链接，目录介质因此可能把外部已签名 xpse 当成自己的 source，
        // 绕过外层 contract/deployment 绑定。
        match std::fs::symlink_metadata(&source) {
            Ok(metadata) => {
                if !metadata.is_dir() {
                    let resolved = regular_media_file(input, &source, "source/source.xpse")?;
                    let sidecar = resolved.with_extension("xpse.sig");
                    if let Ok(sidecar_metadata) = std::fs::symlink_metadata(&sidecar) {
                        if sidecar_metadata.file_type().is_symlink() || sidecar_metadata.is_file() {
                            regular_media_file(input, &sidecar, "source/source.xpse.sig")?;
                        }
                    }
                    let mut verified = self.open_xpse(&resolved, MediaKind::Directory)?;
                    Self::validate_directory_outer_contract(input, &verified)?;
                    validate_unbundle_manifest(
                        input,
                        verified.contract()?,
                        verified.media_sha256().unwrap_or_default(),
                    )?;
                    verified.input = input.to_path_buf();
                    return Ok(verified);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                    "无法读取目录介质 source/source.xpse: {}: {}",
                    source.display(),
                    error
                ))
            }
        }
        if self.trust.signature.mode == "required" {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", 
                "目录介质缺少已签名 source/source.xpse，不能通过 required 信任策略".to_string(),
            );
        }
        self.open_directory_unsigned(input)
    }

    /// M1-GATE-A-01 残余：目录介质的外层 contract 必须与 `source.xpse` 内的
    /// 契约一致。仅校验 source 签名会让“外层 base + source other-deploy”的目录
    /// 通过 verify，并报告/安装 source 的部署。digest 相等已经覆盖大部分字段，
    /// 这里仍显式检查 deployment_id、lock 摘要与包集合，给出清晰错误。
    fn validate_directory_outer_contract(input: &Path, verified: &VerifiedMedia) -> Result<()> {
        let (outer, _) = read_contract_optional(input)?;
        let outer = outer.ok_or_else(|| {
            XpkgError::trust_gate("目录介质缺少外层 contract.json；无法绑定 source.xpse 的契约")
        })?;
        let source = verified.contract()?;
        if outer.digest != source.digest {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "目录外层 contract 与 source.xpse 契约 digest 不符: {} != {}",
                outer.digest, source.digest
            ));
        }
        if outer.deployment_id != verified.deployment_key() {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "目录外层 contract.deployment_id 与 source.xpse 不符: {} != {}",
                outer.deployment_id,
                verified.deployment_key()
            ));
        }
        if outer.lock.sha256 != source.lock.sha256 {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "目录外层 contract.lock.sha256 与 source.xpse 不符: {} != {}",
                outer.lock.sha256, source.lock.sha256
            ));
        }
        if outer.packages.len() != source.packages.len() {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "目录外层 contract 的包集合与 source.xpse 不一致".to_string());
        }
        for package in &outer.packages {
            let matching = source
                .packages
                .iter()
                .find(|candidate| candidate.instance_id == package.instance_id)
                .ok_or_else(|| {
                    XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                        "目录外层 contract 的包不在 source.xpse 中: {}",
                        package.instance_id
                    ))
                })?;
            if matching.file != package.file || matching.sha256 != package.sha256 {
                return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                    "目录外层 contract 的包与 source.xpse 不一致: {}",
                    package.instance_id
                ));
            }
        }
        Ok(())
    }

    fn open_directory_unsigned(&self, input: &Path) -> Result<VerifiedMedia> {
        let temp = tempfile::tempdir().map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let root = temp.path().join("root");
        std::fs::create_dir_all(&root).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        crate::atomic_fs::copy_directory_contents(input, &root)?;
        let (contract, contract_sha256) = read_contract_optional(&root)?;
        let contract = contract.ok_or_else(|| {
            XpkgError::trust_gate(
                "介质缺少 contract.json；4.0.0 只支持带 contract 的部署（AD-001）",
            )
        })?;
        validate_contract_chain(&root, &contract)?;
        let packages = validate_packages(&root, &contract)?;
        if root.join("media.json").is_file() {
            validate_media_manifest(&root, &contract)?;
        }
        let deployment_key = resolve_deployment_scope(&contract)?;
        let media_sha256 = directory_media_sha256(&root)?;
        Ok(VerifiedMedia {
            kind: MediaKind::Directory,
            input: input.to_path_buf(),
            root,
            media_sha256: Some(media_sha256),
            signature: None,
            envelope: None,
            source_copy: None,
            contract: Some(contract),
            contract_sha256,
            packages,
            deployment_key,
            trust: self.trust.clone(),
            _temp: Some(temp),
        })
    }

    fn open_xpse(&self, input: &Path, kind: MediaKind) -> Result<VerifiedMedia> {
        check_media_container(input)?;
        scan_embedded_packages(input)?;

        let temp = tempfile::tempdir().map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let copy = temp.path().join("media.xpse");
        std::fs::copy(input, &copy).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let input_sha256 = sha256_file(input)?;
        let copy_sha256 = sha256_file(&copy)?;
        if input_sha256 != copy_sha256 {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "介质在门禁读取期间发生变化".to_string());
        }

        let (signature, envelope) = self.verify_signature(&copy, input)?;
        check_sha256_sidecar(input, &input_sha256)?;

        let root = temp.path().join("root");
        extract_xpse(&copy, &root)?;
        reject_embedded_journal(&root)?;
        let (contract, contract_sha256) = read_contract_optional(&root)?;
        let contract = contract.ok_or_else(|| {
            XpkgError::trust_gate(
                "介质缺少 contract.json；4.0.0 只支持带 contract 的部署（AD-001）",
            )
        })?;
        validate_contract_chain(&root, &contract)?;
        let packages = validate_packages(&root, &contract)?;
        validate_media_manifest(&root, &contract)?;
        let deployment_key = resolve_deployment_scope(&contract)?;
        if let Some(audit) = &signature {
            let claimed = audit["deployment_id"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            if claimed != deployment_key {
                return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                    "签名 subject.deployment_id 与契约不符: 声称 {} 实际 {}",
                    claimed, deployment_key
                ));
            }
        }

        Ok(VerifiedMedia {
            kind,
            input: input.to_path_buf(),
            root,
            media_sha256: Some(input_sha256),
            signature,
            envelope,
            source_copy: Some(copy),
            contract: Some(contract),
            contract_sha256,
            packages,
            deployment_key,
            trust: self.trust.clone(),
            _temp: Some(temp),
        })
    }

    fn verify_signature(
        &self,
        copy: &Path,
        original: &Path,
    ) -> Result<(Option<Value>, Option<Value>)> {
        let sidecar = original.with_extension("xpse.sig");
        // M1-GATE-A-01：sidecar 也不得是符号链接，否则可以把信任重定向到
        // 任意外部签名文件。
        if let Ok(metadata) = std::fs::symlink_metadata(&sidecar) {
            if metadata.file_type().is_symlink() {
                return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                    "签名 sidecar 是符号链接，拒绝: {}",
                    sidecar.display()
                ));
            }
        }
        if !sidecar.is_file() {
            if self.trust.signature.mode == "required" {
                return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", 
                    "介质缺少签名且信任策略要求签名(required)；none 只能由负责人显式配置"
                        .to_string(),
                );
            }
            return Ok((None, None));
        }
        let envelope = sign::read_envelope(&sidecar)?;
        let audit = sign::verify_media(copy, &envelope, &self.trust)?;
        Ok((Some(audit), Some(envelope)))
    }
}

fn resolve_deployment_scope(contract: &Contract) -> Result<String> {
    crate::contract::validate_deployment_id(&contract.deployment_id)?;
    Ok(contract.deployment_id.clone())
}

/// 未签名目录介质的确定性摘要。
///
/// 算法 `xpn/dir-media/1`：
///
/// ```text
/// sha256( "xpn/dir-media/1\n"
///         || concat_over(sorted_files: "file\0<rel>\0<sha256_hex>\n") )
/// ```
///
/// `<rel>` 是相对介质根的 `/` 分隔路径，按字节序排序；只统计普通文件。
/// 符号链接不跟随、也不计入（门禁把目录复制到临时根时同样不复制符号链接，
/// 摘要因此与实际被验证的内容一致）。`verify` 对 optional/none 目录介质输出
/// 这个值作为 `media_sha256`，满足冻结 verify-result Schema 的 64 位十六进制要求。
fn directory_media_sha256(root: &Path) -> Result<String> {
    use sha2::Digest;
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for entry in walkdir::WalkDir::new(root).follow_links(false) {
        let entry = entry.map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(root)
            .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let mut text = String::new();
        for component in relative.components() {
            if let std::path::Component::Normal(part) = component {
                if !text.is_empty() {
                    text.push('/');
                }
                text.push_str(&part.to_string_lossy());
            }
        }
        files.push((text, entry.path().to_path_buf()));
    }
    files.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
    let mut hash = sha2::Sha256::new();
    hash.update(b"xpn/dir-media/1\n");
    for (relative, path) in files {
        let digest = sha256_file(&path)?;
        hash.update(b"file\0");
        hash.update(relative.as_bytes());
        hash.update(b"\0");
        hash.update(digest.as_bytes());
        hash.update(b"\n");
    }
    Ok(format!("{:x}", hash.finalize()))
}

fn regular_media_file(root: &Path, candidate: &Path, label: &str) -> Result<PathBuf> {
    let root = root
        .canonicalize()
        .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("无法解析介质根 {}: {}", root.display(), e)))?;
    let metadata = std::fs::symlink_metadata(candidate).map_err(|e| {
        XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "无法读取 {}: {}: {}",
            label,
            candidate.display(),
            e
        ))
    })?;
    if metadata.file_type().is_symlink() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "{} 是符号链接，拒绝目录介质引用外部文件: {}",
            label,
            candidate.display()
        ));
    }
    if !metadata.is_file() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("{} 不是普通文件: {}", label, candidate.display()));
    }
    let resolved = candidate.canonicalize().map_err(|e| {
        XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "无法解析 {}: {}: {}",
            label,
            candidate.display(),
            e
        ))
    })?;
    if !resolved.starts_with(&root) {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "{} 逃逸介质根: {} 不在 {} 之下",
            label,
            candidate.display(),
            root.display()
        ));
    }
    Ok(resolved)
}

fn check_media_container(path: &Path) -> Result<()> {
    let file = std::fs::File::open(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            XpkgError::new_categorized(
                "E_TRUSTGATE_FAILED",
                "trust",
                format!("介质不存在: {}", path.display()),
            )
        } else {
            let message = format!("无法读取介质 {}: {}", path.display(), error);
            XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &error).with_message(message)
        }
    })?;
    let archive = zip::ZipArchive::new(file).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
    let comment = archive.comment().to_vec();
    if comment == xpkg::CONTAINER_ZXP.as_bytes() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", 
            "散装 zxp 不是安装单位；请先 index/resolve/bundle 生成 .xpse".to_string(),
        );
    }
    check_container_comment(&comment, Container::Xpse, path)
}

/// 介质内不得携带未完成的 publication 日志：只读检查也必须拒绝。
fn reject_embedded_journal(root: &Path) -> Result<()> {
    let dir = root.join(".xpn-publications");
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(&dir)
        .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?
        .flatten()
    {
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let value: Value = crate::action::read_json(&path).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let state = value["state"].as_str().unwrap_or("");
        if ["publishing", "recovering"].contains(&state) {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "介质包含未完成的发布日志: {}（state={}）",
                path.display(),
                state
            ));
        }
    }
    Ok(())
}

fn check_sha256_sidecar(xpse: &Path, actual: &str) -> Result<()> {
    let sidecar = xpse.with_extension("xpse.sha256");
    if !sidecar.is_file() {
        return Ok(());
    }
    let want = std::fs::read_to_string(&sidecar)
        .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_string();
    if want != actual {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("sha256 校验失败: {}", xpse.display()));
    }
    Ok(())
}

/// 只读识别：读取 xpse 内所有 .zxp 成员的容器 comment，不做解包安装。
fn scan_embedded_packages(path: &Path) -> Result<()> {
    let file = std::fs::File::open(path).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
    if archive.len() > xpkg::MAX_ARCHIVE_MEMBERS {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("介质成员数超过限制: {}", path.display()));
    }
    let temp = tempfile::tempdir().map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
    let mut total = 0u64;
    for index in 0..archive.len() {
        let mut member = archive
            .by_index(index)
            .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        if member.is_dir() {
            continue;
        }
        let name = member
            .name()
            .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?
            .to_string();
        if !name.ends_with(".zxp") {
            continue;
        }
        let staged = temp.path().join(format!("member-{}.zxp", index));
        let mut output = std::fs::File::create(&staged).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let written = std::io::copy(
            &mut member.by_ref().take(xpkg::MAX_ARCHIVE_MEMBER_SIZE + 1),
            &mut output,
        )
        .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        if written > xpkg::MAX_ARCHIVE_MEMBER_SIZE {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("内嵌包 {} 超过大小限制", name));
        }
        total = total
            .checked_add(written)
            .ok_or_else(|| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", "内嵌包总大小溢出".to_string()))?;
        if total > xpkg::MAX_ARCHIVE_TOTAL_SIZE {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("内嵌包总大小超过限制: {}", path.display()));
        }
        drop(output);
        let nested_file = std::fs::File::open(&staged).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let nested = zip::ZipArchive::new(nested_file)
            .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("内嵌包 {} 不是合法归档: {}", name, e)))?;
        check_container_comment(nested.comment(), Container::Zxp, Path::new(&name))?;
    }
    Ok(())
}

/// 只读识别：目录介质内所有 .zxp 必须为 zxp/4，不能因为无外层 ZIP 而跳过。
fn scan_directory_packages(root: &Path) -> Result<()> {
    for entry in walkdir::WalkDir::new(root).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        if entry.path().extension().and_then(|value| value.to_str()) != Some("zxp") {
            continue;
        }
        let file = std::fs::File::open(entry.path()).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let archive = zip::ZipArchive::new(file)
            .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("包 {} 不是合法归档: {}", entry.path().display(), e)))?;
        check_container_comment(archive.comment(), Container::Zxp, entry.path())?;
    }
    Ok(())
}

fn extract_xpse(xpse: &Path, root: &Path) -> Result<()> {
    let file = std::fs::File::open(xpse).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
    check_container_comment(archive.comment(), Container::Xpse, xpse)?;
    xpkg::extract_zip_archive(&mut archive, xpse, root)?;
    Ok(())
}

fn read_contract_optional(root: &Path) -> Result<(Option<Contract>, Option<String>)> {
    let path = root.join("contract.json");
    if !path.is_file() {
        return Ok((None, None));
    }
    let (contract_value, bytes) =
        crate::json_io::read_strict_json_and_bytes_for(&path, "E_TRUSTGATE_FAILED", "trust")?;
    let mut contract: Contract = serde_json::from_value(contract_value)
        .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("contract.json 非法: {}", e)))?;
    contract.validate()?;
    let stored = contract.digest.clone();
    contract.recompute_digest()?;
    if contract.digest != stored {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "contract digest 不符: {} != {}",
            stored, contract.digest
        ));
    }
    Ok((Some(contract), Some(xpkg::sha256_bytes(&bytes))))
}

fn media_manifest(root: &Path) -> Result<Value> {
    let path = root.join("media.json");
    if !path.is_file() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "介质缺少 media.json");
    }
    crate::action::read_json(&path)
}

fn validate_manifest_bindings(root: &Path, manifest: &Value, contract: &Contract) -> Result<()> {
    if manifest["created_at"].as_str() != Some(contract.created_at.as_str()) {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest created_at 与 contract 不一致");
    }
    if manifest["profile"] != serde_json::to_value(&contract.profile).unwrap()
        || manifest["lock"] != serde_json::to_value(&contract.lock).unwrap()
    {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest profile/lock 与 contract 不一致");
    }
    if manifest["index"]["sha256"].as_str() != Some(sha256_file(&root.join("xp_index.json"))?.as_str())
    {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest index 摘要与实际文件不一致");
    }
    let contract_path = root.join("contract.json");
    if manifest["contract"]["sha256"].as_str() != Some(sha256_file(&contract_path)?.as_str())
        || manifest["contract"]["digest"].as_str() != Some(contract.digest.as_str())
    {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest contract 绑定与实际文件不一致");
    }
    let items = manifest["packages"]
        .as_array()
        .ok_or_else(|| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest packages 必须是数组".to_string()))?;
    let mut actual = BTreeMap::new();
    for item in items {
        let id = item["instance_id"]
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest package 缺少 instance_id".to_string()))?;
        let file = item["file"].as_str().unwrap_or("");
        xpkg::validate_relative_path(file)?;
        let size = item["size"]
            .as_u64()
            .ok_or_else(|| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest package size 非法".to_string()))?;
        if actual
            .insert(id.to_string(), (file.to_string(), item["sha256"].clone(), size))
            .is_some()
        {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("media manifest 重复实例: {}", id));
        }
    }
    if actual.len() != contract.packages.len() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest 包集合与 contract 不一致");
    }
    let mut expected_files = BTreeSet::new();
    for package in &contract.packages {
        let path = root.join(&package.file);
        let metadata = std::fs::metadata(&path)
            .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("media manifest 包文件缺失 {}: {}", package.file, e)))?;
        if sha256_file(&path)? != package.sha256 {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("media 包内容摘要不符: {}", package.file));
        }
        let expected = (
            package.file.clone(),
            Value::String(package.sha256.clone()),
            metadata.len(),
        );
        if actual.get(&package.instance_id) != Some(&expected) {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "media manifest 实例绑定不符: {}",
                package.instance_id
            ));
        }
        expected_files.insert(package.file.clone());
    }
    let sources = root.join("sources");
    let mut observed_files = BTreeSet::new();
    if sources.is_dir() {
        for entry in walkdir::WalkDir::new(&sources).follow_links(false) {
            let entry = entry.map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
            if entry.file_type().is_symlink() {
                return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("sources 不允许符号链接: {}", entry.path().display()));
            }
            if entry.file_type().is_file() {
                let relative = entry
                    .path()
                    .strip_prefix(root)
                    .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?
                    .to_string_lossy()
                    .replace('\\', "/");
                observed_files.insert(relative);
            }
        }
    }
    if observed_files != expected_files {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "media manifest 与实际 sources 文件集合不一致（缺失或额外文件）");
    }
    const ROOT_MEMBERS: &[&str] = &[
        "media.json",
        "xp_index.json",
        "xp_lock.json",
        "xprofile.json",
        "contract.json",
        "environments.json",
        "sources",
        "operations",
        "successful-index.json",
        "successful-resolve.json",
        "successful-bundle.json",
        "source",
    ];
    for entry in std::fs::read_dir(root).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))? {
        let entry = entry.map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        let name = entry.file_name().to_string_lossy().to_string();
        if !ROOT_MEMBERS.contains(&name.as_str()) {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("介质包含 manifest 未允许的额外成员: {}", name));
        }
    }
    Ok(())
}

fn validate_media_manifest(root: &Path, contract: &Contract) -> Result<()> {
    let manifest = media_manifest(root)?;
    if manifest["spec"] != xpkg::SPEC_VERSION || manifest["type"] != "media" {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "media.json spec/type 必须为 xpn/4 media");
    }
    const FIELDS: &[&str] = &[
        "spec",
        "type",
        "created_at",
        "tool_version",
        "profile",
        "lock",
        "index",
        "contract",
        "packages",
    ];
    if let Some(field) = manifest
        .as_object()
        .and_then(|object| object.keys().find(|key| !FIELDS.contains(&key.as_str())))
    {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("media.json 包含未知字段 {}", field));
    }
    if manifest["tool_version"].as_str().unwrap_or("").is_empty() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "media.json 缺少 tool_version");
    }
    // V-DEC-04：移除 media.json.sequence 字段与序列校验（出现即拒绝）。
    validate_manifest_bindings(root, &manifest, contract)
}

fn validate_unbundle_manifest(
    root: &Path,
    contract: &Contract,
    source_sha256: &str,
) -> Result<()> {
    let manifest = media_manifest(root)?;
    if manifest["spec"] != xpkg::SPEC_VERSION
        || manifest["type"] != "unbundle-media"
        || manifest["kind"] != "dir"
    {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "目录 media.json 必须为 xpn/4 unbundle-media");
    }
    const FIELDS: &[&str] = &[
        "spec",
        "type",
        "kind",
        "created_at",
        "source",
        "profile",
        "lock",
        "index",
        "contract",
        "deployment_id",
        "packages",
        "signature",
    ];
    if let Some(field) = manifest
        .as_object()
        .and_then(|object| object.keys().find(|key| !FIELDS.contains(&key.as_str())))
    {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("unbundle media.json 包含未知字段 {}", field));
    }
    if manifest["source"]["kind"] != "xpse"
        || manifest["source"]["file"] != "source/source.xpse"
        || manifest["source"]["signature_file"] != "source/source.xpse.sig"
        || manifest["source"]["sha256_file"] != "source/source.xpse.sha256"
        || manifest["source"]["sha256"].as_str() != Some(source_sha256)
    {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "unbundle media.json source 绑定不符");
    }
    if manifest["deployment_id"].as_str() != Some(contract.deployment_id.as_str()) {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "unbundle media.json deployment_id 不符");
    }
    validate_manifest_bindings(root, &manifest, contract)
}

fn validate_contract_chain(root: &Path, contract: &Contract) -> Result<()> {
    let lock = root.join("xp_lock.json");
    if !lock.is_file() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "介质缺少 xp_lock.json；契约无法绑定解析结果".to_string());
    }
    let actual = sha256_file(&lock)?;
    if actual != contract.lock.sha256 {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "contract.lock.sha256 与介质 xp_lock.json 不符: {} != {}",
            contract.lock.sha256, actual
        ));
    }
    let profile = root.join("xprofile.json");
    if !profile.is_file() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", "介质缺少 xprofile.json；契约无法绑定部署布局".to_string());
    }
    let actual = sha256_file(&profile)?;
    if actual != contract.profile.sha256 {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "contract.profile.sha256 与介质 xprofile.json 不符: {} != {}",
            contract.profile.sha256, actual
        ));
    }
    let profile_value = crate::profile::Profile::load(Some(&profile))?;
    if profile_value.name != contract.profile.name {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "contract.profile.name 与介质 xprofile.json 不符: {} != {}",
            contract.profile.name, profile_value.name
        ));
    }
    // M1-REV-007：profile 只绑定摘要/名称时，重封 digest 并重签的契约可以把
    // 安装前缀改到任意目录。这里按 contract 生成时的同一规则
    // （`Profile::prefix_for_instance` + `default_strategy`）重新派生并对齐，
    // 使 profile 真正约束 packages[].logical_prefix / strategy。
    for package in &contract.packages {
        let expected_prefix = profile_value.prefix_for_instance(
            &package.instance_id,
            &package.name,
            &package.pkg_type,
        );
        if package.logical_prefix != expected_prefix {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "contract.packages[].logical_prefix 与 xprofile 派生不符: {} 期望 {} 实际 {}",
                package.instance_id, expected_prefix, package.logical_prefix
            ));
        }
        if package.strategy != profile_value.default_strategy {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "contract.packages[].strategy 与 xprofile 派生不符: {} 期望 {} 实际 {}",
                package.instance_id, profile_value.default_strategy, package.strategy
            ));
        }
    }
    Ok(())
}

fn index_candidates<'a>(
    entries: &'a [IndexEntry],
    file: &str,
    sha256: &str,
) -> Vec<&'a IndexEntry> {
    entries
        .iter()
        .filter(|entry| entry.file == file && entry.sha256 == sha256)
        .collect()
}

/// TrustGate 的 index 复验：元数据全等 + 实际文件大小 + build_config 内容。
///
/// lock 内容语义不在 M1 门禁内：4.0.0 只把锁文件字节摘要绑定到
/// `contract.lock.sha256`，不重新推导 lock 的依赖/绑定内容（见 KNOWN_ISSUES）。
fn recheck_index_entry(
    entry: &IndexEntry,
    xpkg: &crate::xpkg::Xpkg,
    actual_size: u64,
) -> Result<()> {
    validate_index_entry(entry, xpkg)?;
    if entry.size != actual_size {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "index size 与实际包文件大小不符: {} 期望 {} 实际 {}",
            entry.file, entry.size, actual_size
        ));
    }
    if entry.build_config.is_null() {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "index build_config 缺失（4.0.0 要求非 null）: {}",
            entry.name
        ));
    }
    if entry.build_config != crate::xpkg::build_config_value(xpkg) {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "index build_config 与包内 xpkg 重算值不符: {}",
            entry.name
        ));
    }
    Ok(())
}

fn validate_packages(
    root: &Path,
    contract: &Contract,
) -> Result<BTreeMap<String, VerifiedPackage>> {
    let index = crate::resolve::load_index(root)?;
    let index_entries: Vec<IndexEntry> = serde_json::from_value(index["packages"].clone())
        .map_err(|error| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &error, format!("index 非法: {}", error)))?;
    let mut packages = BTreeMap::new();
    for package in &contract.packages {
        let path = locate_package(root, package)?;
        let actual = sha256_file(&path)?;
        if actual != package.sha256 {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "包 sha256 与 contract.packages 不符: {} 期望 {} 实际 {}",
                package.file, package.sha256, actual
            ));
        }
        let xpkg = read_zxp_xpkg(&path)?;
        // M1-REV-018：重复 file+sha256 候选会让“首个真实项在前”掩盖伪造元数据。
        let candidates = index_candidates(&index_entries, &package.file, &package.sha256);
        if candidates.len() > 1 {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "index 包含重复候选(file+sha256): {}",
                package.instance_id
            ));
        }
        let index_entry = candidates.first().copied().ok_or_else(|| {
            XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "contract 包在 index 中没有匹配的来源与摘要: {}",
                package.instance_id
            ))
        })?;
        let actual_size = std::fs::metadata(&path)
            .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?
            .len();
        recheck_index_entry(index_entry, &xpkg, actual_size)?;
        if index_entry.source_id != package.source_id
            || index_entry.build_config_hash != package.build_config_hash
            || index_entry.arch != package.arch
            || index_entry.build_environment_sha256 != package.build_environment_sha256
        {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "index 候选与 contract.packages 元数据不一致: {}",
                package.instance_id
            ));
        }
        let dependencies_match = package.dependencies.len() == xpkg.dependencies.len()
            && package.dependencies.iter().all(|(name, dependency)| {
                dependency.name == *name
                    && xpkg
                        .dependencies
                        .get(name)
                        .is_some_and(|actual| actual.range == dependency.range)
            });
        if xpkg.name != package.name
            || xpkg.version != package.version
            || xpkg.pkg_type != package.pkg_type
            || crate::xpkg::default_build_id(&xpkg) != package.build_id
            || crate::xpkg::build_config_hash(&xpkg) != package.build_config_hash
            || xpkg.arch.as_deref() != Some(package.arch.as_str())
            || xpkg.prerequisites != package.prerequisites
            || xpkg.conffiles != package.conffiles
            || xpkg.build_environment_sha256 != package.build_environment_sha256
            || !dependencies_match
        {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "包内 xpkg 与 contract.packages 不一致: {}",
                package.instance_id
            ));
        }
        validate_package_members(&path, package, contract)?;
        packages.insert(
            package.instance_id.clone(),
            VerifiedPackage {
                instance_id: package.instance_id.clone(),
                file: package.file.clone(),
                path,
                sha256: actual,
            },
        );
    }
    Ok(packages)
}

fn locate_package(root: &Path, package: &crate::contract::PackageSpec) -> Result<PathBuf> {
    let direct = root.join(&package.file);
    if direct.is_file() {
        return contained_package_path(root, &direct);
    }
    let index = crate::resolve::load_index(root)?;
    let entries: Vec<IndexEntry> = serde_json::from_value(index["packages"].clone())
        .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("index 非法: {}", e)))?;
    for entry in entries {
        if entry.file == package.file && entry.sha256 == package.sha256 {
            let path = source_package_path(root, &entry, &index)?;
            return contained_package_path(root, &path);
        }
    }
    crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("介质缺少包 {}", package.file))
}

/// M1-FINAL-A-04：包文件必须位于介质根内。绝对路径、`..` 以及指向外部的
/// 符号链接都在 canonicalize 后被拒绝，避免重签契约把介质外的 zxp 当成介质内容。
fn contained_package_path(root: &Path, candidate: &Path) -> Result<PathBuf> {
    let root = root
        .canonicalize()
        .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("无法解析介质根 {}: {}", root.display(), e)))?;
    let resolved = candidate
        .canonicalize()
        .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("无法解析包路径 {}: {}", candidate.display(), e)))?;
    if !resolved.starts_with(&root) {
        return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
            "包路径逃逸介质根: {} 不在 {} 之下",
            candidate.display(),
            root.display()
        ));
    }
    Ok(resolved)
}

fn validate_package_members(
    path: &Path,
    package: &crate::contract::PackageSpec,
    contract: &Contract,
) -> Result<()> {
    let file = std::fs::File::open(path).map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| XpkgError::io_categorized("E_TRUSTGATE_FAILED", "trust", &e, format!("不是合法归档 {}: {}", path.display(), e)))?;
    check_container_comment(archive.comment(), Container::Zxp, path)?;
    xpkg::validate_zip_archive(&mut archive, path)?;

    let hashes_bytes = member_bytes(&mut archive, ".xpn/hashes.json")?;
    let hashes = crate::json_io::parse_strict_json(
        &hashes_bytes,
        &format!("包内 .xpn/hashes.json: {}", path.display()),
    )
    .map_err(|error| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", error.to_string()))?;
    xpkg::validate_payload_hashes(&hashes)?;
    for (relative, expected) in hashes["files"].as_object().into_iter().flatten() {
        let member = format!("payload/{}", relative);
        let actual = member_sha256(&mut archive, &member)?;
        if Some(actual.as_str()) != expected.as_str() {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "包成员 sha256 与 hashes.json 不符: {}:{}",
                path.display(),
                member
            ));
        }
    }
    for (relative, target) in hashes["links"].as_object().into_iter().flatten() {
        let member = format!("payload/{}", relative);
        let mut link_entry = archive
            .by_name(&member)
            .map_err(|_| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!("包内缺少 {}", member)))?;
        let data = xpkg::read_member_limited(&mut link_entry, 4096)?;
        let actual = String::from_utf8(data)
            .map_err(|_| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!("链接成员 {} 不是 UTF-8", member)))?;
        if Some(actual.as_str()) != target.as_str() {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "包链接目标与 hashes.json 不符: {}:{}",
                path.display(),
                member
            ));
        }
    }

    let files = hashes["files"]
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", "hashes.files 不是对象".to_string()))?;
    let links = hashes["links"]
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", "hashes.links 不是对象".to_string()))?;
    let package_entries: Vec<&crate::contract::Entry> = contract
        .entries
        .iter()
        .filter(|entry| entry.instance_id == package.instance_id)
        .collect();
    let mut expected_paths = std::collections::BTreeSet::new();

    // M1-FINAL-A-01/A-06：契约条目必须与包内 payload 一一对应。
    // 删除条目、删除 source、伪造 source.package 都会在这里失败，
    // 不能再靠 `continue` 跳过摘要校验。
    for (relative, _) in files {
        let final_path = xpkg::instance_payload_path(&package.instance_id, relative)?;
        let member = format!("payload/{}", relative);
        let matches: Vec<&crate::contract::Entry> = package_entries
            .iter()
            .copied()
            .filter(|entry| entry.path == final_path)
            .collect();
        if matches.len() != 1 {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目与包 payload 不一一对应: {}:{} 匹配 {} 个",
                package.instance_id,
                final_path,
                matches.len()
            ));
        }
        let entry = matches[0];
        if entry.kind != "file" {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目类型与包 payload 不符: {}:{} kind={}",
                package.instance_id, final_path, entry.kind
            ));
        }
        let source = entry.source.as_ref().ok_or_else(|| {
            XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目缺少 source: {}:{}",
                package.instance_id, final_path
            ))
        })?;
        if source.package != package.name || source.member != member {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目来源与包不符: {}:{} package={} member={}",
                package.instance_id, final_path, source.package, source.member
            ));
        }
        let staged_expected = entry.sha256_staged.as_deref().ok_or_else(|| {
            XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目缺少 sha256_staged: {}:{}",
                package.instance_id, final_path
            ))
        })?;
        let final_expected = entry.sha256_final.as_deref().ok_or_else(|| {
            XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目缺少 sha256_final: {}:{}",
                package.instance_id, final_path
            ))
        })?;
        let staged = member_sha256(&mut archive, &source.member)?;
        if staged != staged_expected {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目 staged 摘要不符: {} 期望 {} 实际 {}",
                entry.path, staged_expected, staged
            ));
        }
        let final_hash = if entry.substitute {
            let pairs =
                crate::contract::substitution_pairs(&entry.instance_id, &package.logical_prefix)?;
            let refs: Vec<(&[u8], &[u8])> = pairs
                .iter()
                .map(|(pattern, replacement)| (*pattern, replacement.as_slice()))
                .collect();
            let mut member = archive.by_name(&source.member).map_err(|_| {
                XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!("包内缺少 {}", source.member))
            })?;
            xpkg::replace_stream(&mut member, &mut std::io::sink(), &refs)?.sha256
        } else {
            staged
        };
        if final_hash != final_expected {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目 final 摘要不符: {} 期望 {} 实际 {}",
                entry.path, final_expected, final_hash
            ));
        }
        expected_paths.insert(final_path);
    }

    // M1-FINAL-A-02：链接目标必须能从包内链接重新派生，绝对路径或逃逸目标
    // 在 verify 阶段就拒绝，而不是拖到 apply。
    for (relative, target) in links {
        let target = target
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!("链接 {} 的目标不是字符串", relative)))?;
        let final_path = xpkg::instance_payload_path(&package.instance_id, relative)?;
        let member = format!("payload/{}", relative);
        let expected_target = xpkg::instance_link_target(&package.instance_id, relative, target)?;
        xpkg::validate_link_target(&final_path, &expected_target)?;
        let matches: Vec<&crate::contract::Entry> = package_entries
            .iter()
            .copied()
            .filter(|entry| entry.path == final_path)
            .collect();
        if matches.len() != 1 {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约链接条目与包 payload 不一一对应: {}:{} 匹配 {} 个",
                package.instance_id,
                final_path,
                matches.len()
            ));
        }
        let entry = matches[0];
        if entry.kind != "link" {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目类型与包链接不符: {}:{} kind={}",
                package.instance_id, final_path, entry.kind
            ));
        }
        let source = entry.source.as_ref().ok_or_else(|| {
            XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约链接条目缺少 source: {}:{}",
                package.instance_id, final_path
            ))
        })?;
        if source.package != package.name || source.member != member {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约链接条目来源与包不符: {}:{} package={} member={}",
                package.instance_id, final_path, source.package, source.member
            ));
        }
        if entry.target.as_deref() != Some(expected_target.as_str()) {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约链接 target 与包派生不符: {} 期望 {} 实际 {}",
                entry.path,
                expected_target,
                entry.target.as_deref().unwrap_or("<none>")
            ));
        }
        expected_paths.insert(final_path);
    }

    for entry in package_entries {
        if !expected_paths.contains(&entry.path) {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约条目不属于包 payload: {}:{}",
                package.instance_id, entry.path
            ));
        }
    }

    for hook in contract
        .hooks
        .iter()
        .filter(|hook| hook.instance_id == package.instance_id)
    {
        let data = member_bytes(&mut archive, &hook.member)?;
        let actual = xpkg::sha256_bytes(&data);
        if actual != hook.sha256 {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!(
                "契约 hook 摘要不符: {} 期望 {} 实际 {}",
                hook.member, hook.sha256, actual
            ));
        }
    }
    Ok(())
}

fn member_bytes<R: Read + Seek>(archive: &mut zip::ZipArchive<R>, member: &str) -> Result<Vec<u8>> {
    let mut entry = archive
        .by_name(member)
        .map_err(|_| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!("包内缺少 {}", member)))?;
    xpkg::read_member_limited(&mut entry, xpkg::MAX_ARCHIVE_MEMBER_SIZE)
}

fn member_sha256<R: Read + Seek>(archive: &mut zip::ZipArchive<R>, member: &str) -> Result<String> {
    use sha2::Digest;
    let mut entry = archive
        .by_name(member)
        .map_err(|_| XpkgError::new_categorized("E_TRUSTGATE_FAILED", "trust", format!("包内缺少 {}", member)))?;
    let mut hash = sha2::Sha256::new();
    let mut buffer = [0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let size = entry
            .read(&mut buffer)
            .map_err(|e| XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
        if size == 0 {
            break;
        }
        total += size as u64;
        if total > xpkg::MAX_ARCHIVE_MEMBER_SIZE {
            return crate::xpkg::err_categorized("E_TRUSTGATE_FAILED", "trust", format!("包成员 {} 超过大小限制", member));
        }
        hash.update(&buffer[..size]);
    }
    Ok(format!("{:x}", hash.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn index_and_xpkg() -> (IndexEntry, crate::xpkg::Xpkg) {
        let xpkg: crate::xpkg::Xpkg = serde_json::from_value(json!({
            "spec": "xpn/4",
            "name": "app",
            "version": "0.1.0",
            "codename": "dev",
            "type": "xpkg",
            "pkg_type": "resource",
            "arch": "amd64",
        }))
        .unwrap();
        let entry: IndexEntry = serde_json::from_value(json!({
            "name": "app",
            "version": "0.1.0",
            "codename": "dev",
            "arch": "amd64",
            "build_id": crate::xpkg::default_build_id(&xpkg),
            "build_config_hash": crate::xpkg::build_config_hash(&xpkg),
            "build_config": crate::xpkg::build_config_value(&xpkg),
            "source_id": "media",
            "pkg_type": "resource",
            "file": "dist/app.zxp",
            "sha256": "a".repeat(64),
            "size": 42,
        }))
        .unwrap();
        (entry, xpkg)
    }

    #[test]
    fn index_recheck_binds_size_and_build_config() {
        let (entry, xpkg) = index_and_xpkg();
        assert!(recheck_index_entry(&entry, &xpkg, 42).is_ok());
        let error = recheck_index_entry(&entry, &xpkg, 41).unwrap_err();
        assert!(error.message.contains("index size"));
        let mut forged = entry;
        forged.build_config = json!({"forged": true});
        let error = recheck_index_entry(&forged, &xpkg, 42).unwrap_err();
        assert!(error.message.contains("build_config"));
    }

    #[test]
    fn duplicate_index_candidates_are_detected() {
        let (entry, _) = index_and_xpkg();
        let entries = vec![entry.clone(), entry];
        let sha = "a".repeat(64);
        assert_eq!(index_candidates(&entries, "dist/app.zxp", &sha).len(), 2);
        assert!(index_candidates(&entries, "dist/other.zxp", &sha).is_empty());
    }

    #[test]
    fn directory_media_digest_is_sorted_and_content_bound() {
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(temp.path().join("b")).unwrap();
        std::fs::write(temp.path().join("a"), b"one").unwrap();
        std::fs::write(temp.path().join("b/x"), b"two").unwrap();
        let first = directory_media_sha256(temp.path()).unwrap();
        assert_eq!(first.len(), 64);
        assert_eq!(first, directory_media_sha256(temp.path()).unwrap());
        std::fs::write(temp.path().join("a"), b"changed").unwrap();
        assert_ne!(first, directory_media_sha256(temp.path()).unwrap());
    }
}
