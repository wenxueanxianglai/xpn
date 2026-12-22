//! stage：按已验证介质 + 外部计划物化最终 stage 树与 stage-manifest。
//!
//! 不写目标机状态：不取部署锁、不写 installed.json、不推进 applied_media。
//! 外部计划的 actions 必须先与可信派生结果一致（与 apply 同一套验证）。

use crate::deployment_plan::{self, Plan};
use crate::pathguard::PathGuard;
use crate::state::StateDb;
use crate::xpkg::{self, Result};
use serde_json::{json, Value};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

pub struct StageOutput {
    pub manifest_path: PathBuf,
    pub manifest: Value,
}

/// C-DEC-04 / D15：校验 Contract 包级 build_environment_sha256，并返回 stage/
/// strategy 可表达的唯一构建环境摘要（无 ROS/非 ROS 为 None）。
pub(crate) fn contract_build_environment(
    contract: &crate::contract::Contract,
) -> Result<Option<String>> {
    let mut unique = std::collections::BTreeSet::new();
    for package in &contract.packages {
        match &package.build_environment_sha256 {
            Some(value) => {
                if !(value.len() == 64
                    && value
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
                {
                    return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", format!(
                        "包 {} 的 build_environment_sha256 非法（C-DEC-04/D15）",
                        package.instance_id
                    ));
                }
                unique.insert(value.clone());
            }
            None if package.pkg_type == "ros" => {
                return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", format!(
                    "ROS 包 {} 缺少 build_environment_sha256（C-DEC-04/D15）",
                    package.instance_id
                ));
            }
            None => {}
        }
    }
    if unique.len() > 1 {
        return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", 
            "多个包声明了不同的 build_environment_sha256，无法生成单一构建环境绑定（C-DEC-04/D15）"
                .to_string(),
        );
    }
    Ok(unique.into_iter().next())
}

pub fn run_stage(plan_path: &Path, media: &Path, out: &Path) -> Result<StageOutput> {
    let request = crate::apply::load_plan_external_request(plan_path)?;
    let external = &request.plan;
    if external.command != "install" {
        return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", "stage 只接受 install 计划".to_string());
    }
    let gate = crate::trustgate::TrustGate::from_env()?;
    let verified = gate.open(media)?;
    let root = PathBuf::from(&external.install_root);
    let db = StateDb::at(&root);
    let overrides = crate::apply::strategy_overrides(external);
    let derived = deployment_plan::derive_install(
        &verified,
        &root,
        &db,
        &overrides,
    )?;
    request
        .compare(&derived, deployment_plan::PlanComparisonPolicy::Full)
        .map_err(crate::apply::plan_mismatch_error)?;
    let probe_names = crate::apply::probe_names(&verified, &db);
    materialize(&derived, &verified, media, out, &probe_names)
}

fn materialize(
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
    media: &Path,
    out: &Path,
    probe_names: &std::collections::BTreeSet<String>,
) -> Result<StageOutput> {
    // O4-01：失败时只清理本次可安全拥有的空/新输出目录，不触碰既有非空目录。
    let mut existed = false;
    let mut owned_output = false;
    match std::fs::symlink_metadata(out) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {}
        Ok(_) => {
            existed = true;
            let preexisting_nonempty = std::fs::read_dir(out)
                .ok()
                .and_then(|mut entries| entries.next().map(|_| true))
                .unwrap_or(false);
            owned_output = !preexisting_nonempty;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            owned_output = true;
        }
        Err(_) => {}
    }
    let result = materialize_inner(plan, verified, media, out, probe_names);
    if result.is_err() && owned_output {
        if existed {
            if let Ok(metadata) = std::fs::symlink_metadata(out) {
                if metadata.is_dir() && !metadata.file_type().is_symlink() {
                    if let Ok(entries) = std::fs::read_dir(out) {
                        for entry in entries.flatten() {
                            let path = entry.path();
                            let _ = if path.is_dir() {
                                std::fs::remove_dir_all(&path)
                            } else {
                                std::fs::remove_file(&path)
                            };
                        }
                    }
                }
            }
        } else {
            let _ = std::fs::remove_dir_all(out);
        }
    }
    result
}

/// O5-03 / OPT-P-004：每个 package 惰性打开一次 ZXP 归档并在其所有 entry 间复用。
struct StageZipArchive {
    package_path: PathBuf,
    archive: Option<zip::ZipArchive<std::fs::File>>,
}

impl StageZipArchive {
    fn new(package_path: PathBuf) -> Self {
        Self {
            package_path,
            archive: None,
        }
    }

    fn archive(&mut self) -> Result<&mut zip::ZipArchive<std::fs::File>> {
        if self.archive.is_none() {
            let archive_file = std::fs::File::open(&self.package_path)
                .map_err(|e| xpkg::XpkgError::io_categorized("E_STAGE_INVALID", "stage", &e, format!("无法读取 {}: {}", self.package_path.display(), e)))?;
            let archive = zip::ZipArchive::new(archive_file)
                .map_err(|e| xpkg::XpkgError::io_categorized("E_STAGE_INVALID", "stage", &e, format!("不是合法归档 {}: {}", self.package_path.display(), e)))?;
            xpkg::check_container_comment(
                archive.comment(),
                xpkg::Container::Zxp,
                &self.package_path,
            )?;
            self.archive = Some(archive);
        }
        Ok(self.archive.as_mut().unwrap())
    }
}

fn materialize_inner(
    plan: &Plan,
    verified: &crate::trustgate::VerifiedMedia,
    media: &Path,
    out: &Path,
    probe_names: &std::collections::BTreeSet<String>,
) -> Result<StageOutput> {
    let contract = verified.require_contract()?;
    let build_environment_sha256 = contract_build_environment(contract)?;
    // O4-01：stage 输出目录必须是空目录或不存在；拒绝复用非空 workspace，
    // 避免前一次 stage 的陈旧树与本次结果混合。
    match std::fs::symlink_metadata(out) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
            return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", format!(
                "stage 输出路径必须是真实目录且不得为符号链接: {}",
                out.display()
            ));
        }
        Ok(_) => {
            let mut entries = std::fs::read_dir(out)
                .map_err(|e| xpkg::XpkgError::io_categorized("E_STAGE_INVALID", "stage", &e, format!("无法读取 stage 输出目录 {}: {}", out.display(), e)))?;
            if entries.next().is_some() {
                return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", format!(
                    "stage 输出目录非空，拒绝覆盖陈旧树: {}",
                    out.display()
                ));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", format!(
                "无法检查 stage 输出路径 {}: {}",
                out.display(),
                error
            ))
        }
    }
    std::fs::create_dir_all(out).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
    let out = std::fs::canonicalize(out).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
    let guard = PathGuard::new(&out)?;
    let tree = out.join("tree");
    std::fs::create_dir_all(&tree).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;

    let mut items = Vec::new();
    for package in &contract.packages {
        let instance_entries: Vec<&crate::contract::Entry> = contract
            .entries
            .iter()
            .filter(|entry| entry.instance_id == package.instance_id)
            .collect();
        let instance_dir = guard
            .check_directory(&tree.join(crate::identity::safe_name(&package.instance_id)).to_string_lossy())?;
        std::fs::create_dir_all(&instance_dir).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
        let mut stage_zip: Option<StageZipArchive> = None;
        for entry in instance_entries {
            let staged = guard.check_target(&instance_dir.join(&entry.path).to_string_lossy())?;
            if let Some(parent) = staged.parent() {
                std::fs::create_dir_all(parent).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
            }
            if entry.kind == "link" {
                let target = entry
                    .target
                    .clone()
                    .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STAGE_INVALID", "stage", "链接缺少 target".to_string()))?;
                let source = entry.source.as_ref().ok_or_else(|| {
                    xpkg::XpkgError::new_categorized("E_STAGE_INVALID", "stage", format!("契约链接条目缺少来源: {}", entry.path))
                })?;
                let _ = std::fs::remove_file(&staged);
                symlink(&target, &staged).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
                items.push(json!({
                    "instance_id": package.instance_id,
                    "path": entry.path,
                    "physical": staged.to_string_lossy(),
                    "kind": "link",
                    "mode": entry.mode,
                    "uid": entry.uid,
                    "gid": entry.gid,
                    "sha256": xpkg::sha256_bytes(target.as_bytes()),
                    "size": target.len() as u64,
                    "source": {"package": source.package, "member": source.member},
                    "target": target,
                }));
                continue;
            }
            if entry.kind != "file" {
                return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", format!(
                    "契约条目类型不受 stage 支持: {} {}",
                    entry.kind, entry.path
                ));
            }
            let source = entry.source.as_ref().ok_or_else(|| {
                xpkg::XpkgError::new_categorized("E_STAGE_INVALID", "stage", format!("契约缺少条目来源: {}", entry.path))
            })?;
            let package_path = verified.package_path(&package.instance_id)?.to_path_buf();
            if std::fs::symlink_metadata(&staged).is_ok() {
                std::fs::remove_file(&staged).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
            }
            if stage_zip.is_none() {
                stage_zip = Some(StageZipArchive::new(package_path.clone()));
            }
            let member_archive = stage_zip.as_mut().unwrap().archive()?;
            let expected = entry
                .sha256_final
                .as_deref()
                .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STAGE_INVALID", "stage", format!("条目缺少摘要: {}", entry.path)))?;
            let (actual, size) = if entry.substitute {
                let mut member = member_archive.by_name(&source.member).map_err(|_| {
                    xpkg::XpkgError::new_categorized("E_STAGE_INVALID", "stage", format!(
                        "包内缺少 {}: {}",
                        source.member,
                        package_path.display()
                    ))
                })?;
                let mut raw = tempfile::NamedTempFile::new_in(
                    staged.parent().unwrap_or_else(|| Path::new("/tmp")),
                )
                .map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
                xpkg::copy_stream_limited(
                    &mut member,
                    raw.as_file_mut(),
                    xpkg::MAX_ARCHIVE_MEMBER_SIZE,
                )?;
                drop(member);
                let pairs = crate::contract::substitution_pairs(
                    &package.instance_id,
                    &package.logical_prefix,
                )?;
                let refs: Vec<(&[u8], &[u8])> = pairs
                    .iter()
                    .map(|(pattern, replacement)| (*pattern, replacement.as_slice()))
                    .collect();
                let mut input =
                    std::fs::File::open(raw.path()).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
                let outcome = xpkg::replace_stream_to_path(&mut input, &staged, &refs)?;
                (outcome.sha256, outcome.written)
            } else {
                let mut member = member_archive.by_name(&source.member).map_err(|_| {
                    xpkg::XpkgError::new_categorized("E_STAGE_INVALID", "stage", format!(
                        "包内缺少 {}: {}",
                        source.member,
                        package_path.display()
                    ))
                })?;
                let mut output =
                    std::fs::File::create(&staged).map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
                let (size, sha) = xpkg::copy_stream_limited(
                    &mut member,
                    &mut output,
                    xpkg::MAX_ARCHIVE_MEMBER_SIZE,
                )?;
                output
                    .sync_all()
                    .map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
                (sha, size)
            };
            if actual != expected {
                return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", format!(
                    "stage 摘要不符: {} 期望 {} 实际 {}",
                    entry.path, expected, actual
                ));
            }
            std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(entry.mode))
                .map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?;
            items.push(json!({
                "instance_id": package.instance_id,
                "path": entry.path,
                "physical": staged.to_string_lossy(),
                "kind": "file",
                "mode": entry.mode,
                "uid": entry.uid,
                "gid": entry.gid,
                "sha256": actual,
                "size": size,
                "source": {"package": source.package, "member": source.member},
            }));
        }
    }

    // A-DEC-04：stage 直接复制已验证介质 Contract 原始字节（不得重序列化），
    // 并在 manifest 记录 contract_sha256 与 contract_digest 双摘要。
    let contract_path = out.join("contract.json");
    let raw_contract = std::fs::read(verified.root().join("contract.json"))
        .map_err(|e| xpkg::XpkgError::io_categorized("E_STAGE_INVALID", "stage", &e, format!("无法读取已验证介质 contract.json: {}", e)))?;
    let raw_sha = xpkg::sha256_bytes(&raw_contract);
    if raw_sha != verified.contract_sha256()? {
        return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", "stage 复制的 Contract 原始字节摘要与门禁不符".to_string());
    }
    let mut raw_contract_digest = contract.digest.clone();
    if let Ok(mut parsed) = serde_json::from_slice::<crate::contract::Contract>(&raw_contract) {
        parsed.recompute_digest()?;
        raw_contract_digest = parsed.digest;
    }
    if raw_contract_digest != contract.digest {
        return crate::xpkg::err_categorized("E_STAGE_INVALID", "stage", "stage Contract 语义 digest 校验失败".to_string());
    }
    crate::atomic_fs::write_bytes_atomic(
        out.as_path(),
        &contract_path,
        &raw_contract,
        0o644,
        unsafe { libc::geteuid() },
        unsafe { libc::getegid() },
        None,
    )?;

    // 统一 DEB 物化所需的包级控制元数据与探测名集合；deploy 与 strategy 共用同一来源。
    let mut stage_packages = serde_json::Map::new();
    for package in &contract.packages {
        let package_path = verified.package_path(&package.instance_id)?;
        let xpkg = crate::index::read_zxp_xpkg(&package_path)?;
        let meta = crate::deb::DebControlMetadata::from_xpkg(&xpkg)?;
        meta.validate_against(package)?;
        stage_packages.insert(
            package.instance_id.clone(),
            serde_json::to_value(meta).map_err(|e| {
                xpkg::XpkgError::io_categorized(
                    "E_STAGE_INVALID",
                    "stage",
                    &e,
                    format!("stage 包元数据序列化失败: {}", package.instance_id),
                )
            })?,
        );
    }
    let packages_document = json!({
        "spec": "xpn/4",
        "type": "stage-packages",
        "probe_names": probe_names,
        "packages": stage_packages,
    });
    crate::action::write_json_atomic(&out.join("packages.json"), &packages_document)?;

    let media_sha256 = verified
        .media_sha256()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_STAGE_INVALID", "stage", "stage 需要可计算摘要的 .xpse 介质".to_string()))?;
    let mut manifest = json!({
        "spec": "xpn/4",
        "type": "stage-manifest",
        "plan_digest": plan.plan_digest,
        "build_environment_sha256": build_environment_sha256,
        "media": {
            "kind": verified.kind().as_str(),
            "sha256": media_sha256,
            "contract_sha256": raw_sha,
            "contract_digest": contract.digest,
        },
        "state_revision": plan.preconditions.state_revision,
        "state_sha256": plan.preconditions.state_sha256,
        "created_at": xpkg::now_utc_iso()?,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "items": items,
        "manifest_sha256": "",
    });
    let digest = manifest_digest(&manifest)?;
    manifest["manifest_sha256"] = json!(digest);
    let manifest_path = out.join("stage-manifest.json");
    crate::action::write_json_atomic(&manifest_path, &manifest)?;
    crate::info!("stage 输出: {} (media {})", out.display(), media.display());
    Ok(StageOutput {
        manifest_path,
        manifest,
    })
}

pub(crate) fn manifest_digest(value: &Value) -> Result<String> {
    let mut body = value.clone();
    if let Some(object) = body.as_object_mut() {
        object.remove("manifest_sha256");
        object.remove("plan_sha256_digest_placeholder");
    }
    Ok(xpkg::sha256_bytes(
        serde_json::to_string(&body)
            .map_err(|e| xpkg::XpkgError::from_io_error("E_STAGE_INVALID", "stage", &e))?
            .as_bytes(),
    ))
}

