//! xpn bundle:lock 精确集合 + 部署 profile → 自描述 .xpse。

use crate::index::source_package_path;
use crate::index::{read_zxp_xpkg, validate_index_entry};
use crate::profile::Profile;
use crate::resolve::{load_index, selected_entries_with_ids};
use crate::xpkg::{
    check_container_comment, media_filename, sha256_file, Container, Result, XpkgError,
    CONTAINER_XPSE, SPEC_VERSION,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;
fn read_hashes(package: &Path) -> Result<Value> {
    let file = std::fs::File::open(package).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    check_container_comment(archive.comment(), Container::Zxp, package)?;
    crate::xpkg::validate_zip_archive(&mut archive, package)?;
    let mut member = archive
        .by_name(".xpn/hashes.json")
        .map_err(|_| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", format!("包内缺少 hashes: {}", package.display())))?;
    let data = crate::xpkg::read_member_limited(&mut member, crate::xpkg::MAX_METADATA_SIZE)?;
    crate::json_io::parse_strict_json(
        &data,
        &format!("包内 .xpn/hashes.json: {}", package.display()),
    )
    .map_err(|error| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", error.to_string()))
}

pub fn has_embedded_profile(xpse: &Path) -> Result<bool> {
    let file = std::fs::File::open(xpse).map_err(|error| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &error))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|error| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &error))?;
    check_container_comment(archive.comment(), Container::Xpse, xpse)?;
    let present = archive.by_name("xprofile.json").is_ok();
    Ok(present)
}

fn prepare_profile(
    explicit: Option<&Path>,
    builtin: bool,
) -> Result<(Profile, Option<Value>, Option<PathBuf>)> {
    if builtin {
        return Ok((Profile::builtin()?, Some(Profile::builtin_value()?), None));
    }
    let Some(source) = explicit else {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", 
            "bundle 需要 --in_profile 或 media/xprofile.json，或 --profile_mode builtin"
                .to_string(),
        );
    };
    Ok((
        Profile::load(Some(source))?,
        None,
        Some(source.to_path_buf()),
    ))
}

fn stage_member(
    stage: &Path,
    source: &Path,
    archive_name: &str,
    members: &mut Vec<PathBuf>,
    overrides: &mut BTreeMap<PathBuf, String>,
) -> Result<PathBuf> {
    let staged = stage.join(format!("member-{}", members.len()));
    std::fs::copy(source, &staged).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    members.push(staged.clone());
    overrides.insert(staged.clone(), archive_name.to_string());
    Ok(staged)
}

fn stage_json(
    stage: &Path,
    value: &Value,
    archive_name: &str,
    members: &mut Vec<PathBuf>,
    overrides: &mut BTreeMap<PathBuf, String>,
) -> Result<PathBuf> {
    let staged = stage.join(format!("member-{}", members.len()));
    std::fs::write(&staged, serde_json::to_string_pretty(value).unwrap())
        .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    members.push(staged.clone());
    overrides.insert(staged.clone(), archive_name.to_string());
    Ok(staged)
}

#[allow(clippy::too_many_arguments)]
fn verify_contract(
    media_dir: &Path,
    entries: &[(String, crate::index::IndexEntry)],
    profile: &crate::profile::Profile,
    profile_source: Option<&Path>,
    profile_value: Option<&Value>,
    lock_path: &Path,
) -> Result<PathBuf> {
    let path = media_dir.join("contract.json");
    if !path.is_file() {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!(
            "介质缺少 contract.json；请先执行 xpn contract，4.0.0 不允许生成无契约介质: {}",
            path.display()
        ));
    }
    let contract_value =
        crate::json_io::read_strict_json_for(&path, "E_BUNDLE_FAILED", "bundle")?;
    let mut contract: crate::contract::Contract = serde_json::from_value(contract_value)
        .map_err(|e| XpkgError::io_categorized("E_BUNDLE_FAILED", "bundle", &e, format!("contract.json 非法: {}", e)))?;
    contract.validate()?;
    let stored = contract.digest.clone();
    contract.recompute_digest()?;
    if contract.digest != stored {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!(
            "contract digest 不符: {} != {}",
            stored, contract.digest
        ));
    }
    if contract.lock.sha256 != crate::xpkg::sha256_file(lock_path)? {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "contract.lock.sha256 与介质 lock 不符".to_string());
    }
    let profile_sha = match profile_source {
        Some(source) => crate::xpkg::sha256_file(source)?,
        None => {
            let value =
                profile_value.ok_or_else(|| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", "bundle 缺少 profile 内容".to_string()))?;
            let bytes = serde_json::to_string_pretty(value)
                .map_err(|error| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &error))?;
            crate::xpkg::sha256_bytes(bytes.as_bytes())
        }
    };
    if contract.profile.sha256 != profile_sha {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "contract.profile.sha256 与当前 profile 不符".to_string());
    }
    if contract.packages.len() != entries.len() {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "contract 包集合与 lock 不一致".to_string());
    }
    let mut expected = BTreeMap::new();
    for (id, entry) in entries {
        expected.insert(
            id.clone(),
            (
                entry.file.clone(),
                entry.sha256.clone(),
                profile.prefix_for_instance(id, &entry.name, &entry.pkg_type),
            ),
        );
    }
    for package in &contract.packages {
        match expected.get(&package.instance_id) {
            Some((file, sha, prefix))
                if file == &package.file
                    && sha == &package.sha256
                    && prefix == &package.logical_prefix => {}
            _ => {
                return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!(
                    "contract 包声明与 lock 不符: {}",
                    package.instance_id
                ))
            }
        }
    }
    Ok(path)
}

fn archived_action_pointer(mut pointer: Value, field: &str, archive_name: &str) -> Value {
    let id = pointer["operate_id"].as_str().unwrap_or("").to_string();
    pointer["operation"] = json!(format!("operations/{}/operation.json", id));
    pointer["output"][field] = json!(archive_name);
    pointer["record"]["output"][field] = json!(archive_name);
    pointer
}

fn default_output_path(media_dir: &Path, name: &str) -> Result<PathBuf> {
    let output = media_dir.join(name);
    if output.parent() != Some(media_dir) {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "默认 xpse 输出路径逃逸介质根".to_string());
    }
    Ok(output)
}

pub fn default_output(
    media_dir: &Path,
    profile_path: Option<&Path>,
    resolve_pointer: Option<&Path>,
    profile_builtin: bool,
) -> Result<PathBuf> {
    let lock_path = if let Some(pointer) = resolve_pointer {
        let value = crate::action::pointer(pointer)?;
        PathBuf::from(
            value["output"]["lock"]
                .as_str()
                .ok_or_else(|| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", "resolve 指针缺少 output.lock".to_string()))?,
        )
    } else {
        media_dir.join("xp_lock.json")
    };
    let lock = crate::action::read_json(&lock_path)?;
    let index = load_index(media_dir)?;
    let entries = selected_entries_with_ids(&index, &lock)?;
    let (profile, _, _) = prepare_profile(profile_path, profile_builtin)?;
    let mut architectures = Vec::new();
    for (_, entry) in entries {
        if entry.arch != "all" {
            architectures.push(entry.arch);
        }
    }
    let first = architectures.first().cloned();
    if architectures.iter().any(|arch| Some(arch.clone()) != first) {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "同一介质包含不兼容架构，无法确定默认输出名".to_string());
    }
    let arch = first.as_deref().unwrap_or("all");
    let name = match lock.get("release") {
        Some(release) => media_filename(
            release["name"].as_str().unwrap_or("media"),
            &profile.name,
            release["codename"].as_str().unwrap_or("dev"),
            release["version"].as_str().unwrap_or("0.0.0"),
            arch,
        ),
        None => media_filename(
            media_dir
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .as_ref(),
            &profile.name,
            "dev",
            "0.0.0",
            arch,
        ),
    };
    default_output_path(media_dir, &name)
}

pub fn run_bundle(
    media_dir: &Path,
    out_file: Option<&Path>,
    profile_path: Option<&Path>,
    resolve_pointer: Option<&Path>,
    command: Option<serde_json::Value>,
    profile_builtin: bool,
) -> Result<PathBuf> {
    let (lock_pointer, lock_path) = if let Some(pointer) = resolve_pointer {
        let value = crate::action::pointer_with_recovery(pointer)?;
        let lock = PathBuf::from(value["output"]["lock"].as_str().unwrap_or(""));
        crate::action::pointer_with_hash(pointer, &lock)?;
        (pointer.to_path_buf(), lock)
    } else {
        let pointer = media_dir.join("successful-resolve.json");
        let lock = if pointer.is_file() {
            let value = crate::action::pointer_with_recovery(&pointer)?;
            PathBuf::from(value["output"]["lock"].as_str().unwrap_or(""))
        } else {
            media_dir.join("xp_lock.json")
        };
        (pointer, lock)
    };
    if lock_pointer.is_file() {
        crate::action::pointer_with_hash(&lock_pointer, &lock_path)?;
    }
    let parent = if lock_pointer.is_file() {
        crate::action::pointer_with_recovery(&lock_pointer)?["operate_id"]
            .as_str()
            .map(str::to_string)
    } else {
        None
    };
    let operation_input = json!({"out": out_file, "profile": profile_path, "parent_operate_id": parent, "command": command});
    let mut action = crate::action::Action::new(
        media_dir,
        "bundle",
        operation_input.clone(),
        Some(media_dir.join("action.lock")),
    )?;
    match run_bundle_inner(
        media_dir,
        out_file,
        profile_path,
        &action.id,
        parent.clone(),
        &lock_path,
        &lock_pointer,
        operation_input,
        profile_builtin,
    ) {
        Ok((out, mut publication)) => {
            let output = json!({"xpse": out, "sha256": sha256_file(&out)?});
            let pointer = out.parent().unwrap().join("successful-bundle.json");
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

#[allow(clippy::too_many_arguments)]
fn run_bundle_inner(
    media_dir: &Path,
    out_file: Option<&Path>,
    profile_path: Option<&Path>,
    operation_id: &str,
    parent: Option<String>,
    lock_path: &Path,
    lock_pointer: &Path,
    operation_input: Value,
    profile_builtin: bool,
) -> Result<(PathBuf, crate::action::Publication)> {
    let index_path = crate::resolve::index_file(media_dir)?;
    let index = load_index(media_dir)?;
    if !lock_path.is_file() {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "介质缺少 xp_lock.json;请先执行 xpn resolve".to_string());
    }
    let lock = crate::action::read_json(lock_path)?;
    if !crate::xpkg::spec_supported(index["spec"].as_str().unwrap_or(""))
        || !crate::xpkg::spec_supported(lock["spec"].as_str().unwrap_or(""))
    {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "index/lock spec 版本不符".to_string());
    }
    if lock.get("release").is_some() && index.get("release") != lock.get("release") {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "index 与 lock 的 release 宣称不一致".to_string());
    }
    let entries = selected_entries_with_ids(&index, &lock)?;
    let (profile, profile_value, profile_source) = prepare_profile(profile_path, profile_builtin)?;
    let contract_path = verify_contract(
        media_dir,
        &entries,
        &profile,
        profile_source.as_deref(),
        profile_value.as_ref(),
        lock_path,
    )?;
    let contract_value =
        crate::json_io::read_strict_json_for(&contract_path, "E_BUNDLE_FAILED", "bundle")?;
    let contract: crate::contract::Contract = serde_json::from_value(contract_value)
        .map_err(|e| XpkgError::io_categorized("E_BUNDLE_FAILED", "bundle", &e, format!("contract.json 非法: {}", e)))?;
    let mut manifest_packages = Vec::new();
    for (instance_id, entry) in &entries {
        let package = source_package_path(media_dir, entry, &index)?;
        manifest_packages.push(json!({
            "instance_id": instance_id,
            "file": entry.file,
            "sha256": entry.sha256,
            "size": std::fs::metadata(&package).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?.len(),
        }));
    }
    let media_manifest = json!({
        "spec": SPEC_VERSION,
        "type": "media",
        "created_at": contract.created_at,
        "tool_version": env!("CARGO_PKG_VERSION"),
        "profile": {"name": profile.name, "sha256": contract.profile.sha256},
        "lock": {"sha256": contract.lock.sha256},
        "index": {"sha256": sha256_file(&index_path)?},
        "contract": {"sha256": sha256_file(&contract_path)?, "digest": contract.digest},
        "packages": manifest_packages,
    });

    let archive_stage = tempfile::tempdir_in(media_dir).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let mut members = Vec::new();
    let mut archive_overrides = BTreeMap::new();
    stage_member(
        archive_stage.path(),
        &index_path,
        "xp_index.json",
        &mut members,
        &mut archive_overrides,
    )?;
    let profile_staged = match (&profile_source, &profile_value) {
        (Some(source), _) => stage_member(
            archive_stage.path(),
            source,
            "xprofile.json",
            &mut members,
            &mut archive_overrides,
        )?,
        (None, Some(value)) => stage_json(
            archive_stage.path(),
            value,
            "xprofile.json",
            &mut members,
            &mut archive_overrides,
        )?,
        (None, None) => return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "bundle 缺少 profile 内容".to_string()),
    };
    stage_member(
        archive_stage.path(),
        lock_path,
        "xp_lock.json",
        &mut members,
        &mut archive_overrides,
    )?;
    stage_member(
        archive_stage.path(),
        &contract_path,
        "contract.json",
        &mut members,
        &mut archive_overrides,
    )?;
    stage_json(
        archive_stage.path(),
        &media_manifest,
        "media.json",
        &mut members,
        &mut archive_overrides,
    )?;
    let environments = media_dir.join("environments.json");
    if environments.is_file() {
        members.push(environments);
    }

    let mut archived_operation_ids = std::collections::BTreeSet::new();
    let index_pointer = if lock["index_operation"].is_object() {
        lock["index_operation"].clone()
    } else {
        let path = media_dir.join("successful-index.json");
        if path.is_file() {
            crate::action::pointer_with_recovery(&path)?
        } else {
            Value::Null
        }
    };
    if index_pointer.is_object() {
        let id = index_pointer["operate_id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        archived_operation_ids.insert(id);
        let archived = archived_action_pointer(index_pointer.clone(), "index", "xp_index.json");
        stage_json(
            archive_stage.path(),
            &archived,
            "successful-index.json",
            &mut members,
            &mut archive_overrides,
        )?;
        stage_json(
            archive_stage.path(),
            &archived["record"],
            &format!(
                "operations/{}/operation.json",
                archived["operate_id"].as_str().unwrap_or("")
            ),
            &mut members,
            &mut archive_overrides,
        )?;
    }
    if lock_pointer.is_file() {
        let resolve_pointer = crate::action::pointer_with_recovery(lock_pointer)?;
        let id = resolve_pointer["operate_id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        archived_operation_ids.insert(id);
        let archived = archived_action_pointer(resolve_pointer.clone(), "lock", "xp_lock.json");
        stage_json(
            archive_stage.path(),
            &archived,
            "successful-resolve.json",
            &mut members,
            &mut archive_overrides,
        )?;
        stage_json(
            archive_stage.path(),
            &archived["record"],
            &format!(
                "operations/{}/operation.json",
                archived["operate_id"].as_str().unwrap_or("")
            ),
            &mut members,
            &mut archive_overrides,
        )?;
    }

    let operations = media_dir.join("operations");
    if operations.is_dir() {
        for entry in WalkDir::new(&operations)
            .sort_by_file_name()
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file()
                && !archived_operation_ids
                    .iter()
                    .any(|id| entry.path().starts_with(operations.join(id)))
                && !entry.path().starts_with(operations.join(operation_id))
            {
                members.push(entry.path().to_path_buf());
            }
        }
    }

    let mut architectures = Vec::new();
    let mut archive_packages = BTreeMap::new();
    let mut hashes_by_id = BTreeMap::new();
    for (id, entry) in &entries {
        let package = source_package_path(media_dir, entry, &index)?;
        if sha256_file(&package)? != entry.sha256 {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("包 sha256 不符: {}", entry.file));
        }
        let xpkg = read_zxp_xpkg(&package)?;
        validate_index_entry(entry, &xpkg)?;
        architectures.push(entry.arch.clone());
        let hashes = read_hashes(&package)?;
        crate::xpkg::validate_payload_hashes(&hashes)?;
        hashes_by_id.insert(id.clone(), hashes);
        archive_packages.insert(entry.file.clone(), package);
    }
    let projections = crate::plan::MediaPathProjection::from_entries(
        &entries,
        &profile,
        Path::new("/"),
        &hashes_by_id,
    )?;
    let mut owners: BTreeMap<String, String> = BTreeMap::new();
    for projection in projections {
        for path in projection.paths {
            if let Some(other) = owners.insert(path.clone(), projection.instance_id.clone()) {
                return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!(
                    "介质路径冲突: {} 同时属于 {} 和 {}",
                    path, other, projection.instance_id
                ));
            }
        }
    }
    let concrete: Vec<&str> = architectures
        .iter()
        .map(String::as_str)
        .filter(|arch| *arch != "all")
        .collect();
    let first = concrete.first().copied();
    if concrete.iter().any(|arch| Some(*arch) != first) {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("同一介质包含不兼容架构: {:?}", architectures));
    }
    let arch = first.unwrap_or("all");

    let out = match out_file {
        Some(path) => path.to_path_buf(),
        None => {
            let name = match lock.get("release") {
                Some(release) => media_filename(
                    release["name"].as_str().unwrap_or("media"),
                    &profile.name,
                    release["codename"].as_str().unwrap_or("dev"),
                    release["version"].as_str().unwrap_or("0.0.0"),
                    arch,
                ),
                None => media_filename(
                    media_dir.file_name().unwrap().to_string_lossy().as_ref(),
                    &profile.name,
                    "dev",
                    "0.0.0",
                    arch,
                ),
            };
            default_output_path(media_dir, &name)?
        }
    };
    crate::log::verbose(&format!(
        "生效配置: xpn bundle --in {} --in_profile {} --out {}",
        media_dir.display(),
        media_dir.join("xprofile.json").display(),
        out.display()
    ));
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    }
    let final_out = out.clone();
    let out = out.with_extension(format!("xpse.tmp-{}", crate::action::operation_id()?));
    members.sort();
    members.dedup();
    let file = std::fs::File::create(&out).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default());
    for member in &members {
        let rel = if let Some(relative) = archive_overrides.get(member) {
            relative.clone()
        } else {
            member
                .strip_prefix(media_dir)
                .map_err(|_| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", "成员不在介质根内".to_string()))?
                .to_string_lossy()
                .replace('\\', "/")
        };
        zip.start_file(rel, options.unix_permissions(0o644))
            .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        let mut input = std::fs::File::open(member).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        std::io::copy(&mut input, &mut zip).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    }
    for (relative, package) in archive_packages {
        zip.start_file(relative, options.unix_permissions(0o644))
            .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        let mut input = std::fs::File::open(package).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        std::io::copy(&mut input, &mut zip).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    }
    let internal_record = json!({
        "spec": SPEC_VERSION, "type": "bundle-operation", "operate_id": operation_id,
        "status": "succeeded", "stage": "finished", "input": operation_input, "output": {"xpse": final_out}, "error": Value::Null,
    });
    let internal_pointer = json!({
        "operate_id": operation_id, "parent_operate_id": parent, "status": "succeeded",
        "operation": format!("operations/{}/operation.json", operation_id),
        "record": internal_record,
        "output": {"xpse": final_out},
    });
    zip.start_file(
        format!("operations/{}/operation.json", operation_id),
        options.unix_permissions(0o644),
    )
    .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    zip.write_all(
        serde_json::to_string_pretty(&internal_record)
            .unwrap()
            .as_bytes(),
    )
    .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    zip.start_file("successful-bundle.json", options.unix_permissions(0o644))
        .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    zip.write_all(
        serde_json::to_string_pretty(&internal_pointer)
            .unwrap()
            .as_bytes(),
    )
    .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    zip.set_comment(CONTAINER_XPSE.to_string())
        .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    zip.finish().map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;

    let digest = sha256_file(&out)?;
    let sidecar = final_out.with_extension("xpse.sha256");
    let sidecar_temp =
        final_out.with_extension(format!("xpse.sha256.tmp-{}", crate::action::operation_id()?));
    std::fs::write(
        &sidecar_temp,
        format!(
            "{}  {}\n",
            digest,
            final_out.file_name().unwrap().to_string_lossy()
        ),
    )
    .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let publication = crate::action::publish_guard(
        media_dir,
        &[
            (out, final_out.clone()),
            (sidecar_temp, sidecar.clone()),
            (profile_staged, media_dir.join("xprofile.json")),
        ],
    )?;
    crate::info!("  已生成: {}", final_out.display());
    crate::info!("  sha256: {}", sidecar.display());
    Ok((final_out, publication))
}

fn atomic_exchange(left: &Path, right: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let left = std::ffi::CString::new(left.as_os_str().as_bytes())
        .map_err(|_| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", "解包路径包含 NUL".to_string()))?;
    let right = std::ffi::CString::new(right.as_os_str().as_bytes())
        .map_err(|_| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", "解包路径包含 NUL".to_string()))?;
    // SAFETY: both C strings are alive and point to existing directories.
    let result = crate::atomic_fs::retry_eintr(|| unsafe {
        libc::renameat2(
            libc::AT_FDCWD,
            left.as_ptr(),
            libc::AT_FDCWD,
            right.as_ptr(),
            libc::RENAME_EXCHANGE,
        )
    });
    if result == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error
        .raw_os_error()
        .is_some_and(|code| [libc::EINVAL, libc::ENOSYS, libc::EOPNOTSUPP].contains(&code))
    {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!(
            "文件系统不支持 renameat2 RENAME_EXCHANGE，拒绝降级替换解包目录: {}",
            error
        ));
    }
    crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("原子替换解包目录失败: {}", error))
}

fn unpack_journal_path(out_dir: &Path) -> PathBuf {
    out_dir.with_extension("xpn-unpack-journal.json")
}

fn recover_unpack_output(out_dir: &Path) -> Result<()> {
    let journal = unpack_journal_path(out_dir);
    if !journal.is_file() {
        return Ok(());
    }
    let value = crate::action::read_json(&journal)?;
    if !crate::xpkg::spec_supported(value["spec"].as_str().unwrap_or(""))
        || value["type"] != "unpack-publication"
    {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "解包恢复记录 spec/type 不符".to_string());
    }
    let object = value
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", "解包恢复记录必须是对象".to_string()))?;
    if object
        .keys()
        .any(|key| !["spec", "type", "backup"].contains(&key.as_str()))
    {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "解包恢复记录包含未知字段".to_string());
    }
    let backup = PathBuf::from(value["backup"].as_str().unwrap_or(""));
    let expected_parent = out_dir.parent().unwrap_or_else(|| Path::new("."));
    let expected_prefix = out_dir
        .with_extension("xpn-unpack-backup-")
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    if backup.parent() != Some(expected_parent)
        || !backup
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .starts_with(&expected_prefix)
    {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("解包恢复备份路径越界: {}", backup.display()));
    }
    if backup.exists()
        && (!backup.is_dir()
            || std::fs::symlink_metadata(&backup)
                .map(|metadata| metadata.file_type().is_symlink())
                .unwrap_or(true))
    {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("解包恢复备份不是真实目录: {}", backup.display()));
    }
    if out_dir.exists() {
        if backup.exists() {
            std::fs::remove_dir_all(&backup).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        }
    } else {
        if !backup.exists() {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("解包输出和旧备份均不存在: {}", out_dir.display()));
        }
        std::fs::rename(&backup, out_dir).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        if let Some(parent) = out_dir.parent() {
            crate::atomic_fs::fsync_dir(parent)?;
        }
    }
    crate::atomic_fs::remove_file_synced(&journal)?;
    Ok(())
}

fn extract(
    archive_path: &Path,
    out_dir: &Path,
    force: bool,
    container: Container,
) -> Result<usize> {
    if out_dir == Path::new("/") {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "解包输出不能是文件系统根目录".to_string());
    }
    if let Some(parent) = out_dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    }
    let _lock = crate::lock::FileLock::acquire(
        &out_dir.with_extension("xpn-unpack.lock"),
        crate::lock::LockKind::Action,
    )?;
    recover_unpack_output(out_dir)?;
    if out_dir.exists() {
        if !out_dir.is_dir() {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("解包输出不是目录: {}", out_dir.display()));
        }
        if out_dir
            .read_dir()
            .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?
            .next()
            .is_some()
            && !force
        {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!(
                "目标目录已存在且非空: {}(用 --overwrite 原子替换)",
                out_dir.display()
            ));
        }
    }
    let file = std::fs::File::open(archive_path).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    check_container_comment(archive.comment(), container, archive_path)?;
    crate::xpkg::validate_zip_archive(&mut archive, archive_path)?;
    let parent = out_dir.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let work = tempfile::tempdir_in(parent).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let extracted = work.path().join("content");
    std::fs::create_dir_all(&extracted).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let count = crate::xpkg::extract_zip_archive(&mut archive, archive_path, &extracted)?;
    if out_dir.exists() {
        atomic_exchange(out_dir, &extracted)?;
    } else {
        std::fs::rename(&extracted, out_dir).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    }
    if let Some(parent) = out_dir.parent() {
        crate::atomic_fs::fsync_dir(parent)?;
    }
    Ok(count)
}

#[derive(Debug, Clone)]
pub struct UnpackOptions {
    pub layout: String,
    pub select: Vec<String>,
    pub exclude: Vec<String>,
    pub on_missing: String,
    pub on_extra: String,
    pub dirs: String,
    pub empty_dirs: String,
    pub strip_prefix: Option<String>,
    pub map: Vec<(String, String)>,
    pub mode_source: String,
    pub layout_prefix: Option<String>,
    pub substitutions: Vec<(Vec<u8>, Vec<u8>)>,
    pub apply_owner: bool,
    pub owners: BTreeMap<String, (u32, u32)>,
}

impl Default for UnpackOptions {
    fn default() -> Self {
        Self {
            layout: "media".to_string(),
            select: Vec::new(),
            exclude: Vec::new(),
            on_missing: "error".to_string(),
            on_extra: "warn".to_string(),
            dirs: "create".to_string(),
            empty_dirs: "keep".to_string(),
            strip_prefix: None,
            map: Vec::new(),
            mode_source: "archive".to_string(),
            layout_prefix: None,
            substitutions: Vec::new(),
            apply_owner: false,
            owners: BTreeMap::new(),
        }
    }
}

fn map_member_name(name: &str, options: &UnpackOptions) -> Result<Option<String>> {
    let mut relative = name.trim_end_matches('/').to_string();
    if options.layout == "payload" {
        match relative.strip_prefix("payload/") {
            Some(rest) => relative = rest.to_string(),
            None => return Ok(None),
        }
    }
    if let Some(prefix) = &options.layout_prefix {
        if let Some(rest) = relative.strip_prefix("payload/") {
            relative = format!("{}/{}", prefix.trim_matches('/'), rest);
        }
    }
    if let Some(prefix) = &options.strip_prefix {
        if let Some(rest) = relative.strip_prefix(prefix.as_str()) {
            relative = rest.trim_start_matches('/').to_string();
        }
    }
    for (from, to) in &options.map {
        if let Some(rest) = relative.strip_prefix(from.as_str()) {
            relative = format!("{}{}", to.trim_end_matches('/'), rest)
                .trim_start_matches('/')
                .to_string();
        }
    }
    if relative.is_empty() {
        return Ok(None);
    }
    if let Err(error) = crate::xpkg::validate_relative_path(&relative) {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("映射后的路径非法: {}: {}", relative, error));
    }
    Ok(Some(relative))
}

fn extract_optioned(
    archive_path: &Path,
    out_dir: &Path,
    force: bool,
    container: Container,
    options: &UnpackOptions,
) -> Result<usize> {
    if out_dir == Path::new("/") {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "解包输出不能是文件系统根目录".to_string());
    }
    if options.apply_owner && options.owners.is_empty() {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "--apply_owner 需要 --from_plan 提供 uid/gid".to_string());
    }
    if let Some(parent) = out_dir.parent() {
        std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    }
    let _lock = crate::lock::FileLock::acquire(
        &out_dir.with_extension("xpn-unpack.lock"),
        crate::lock::LockKind::Action,
    )?;
    recover_unpack_output(out_dir)?;
    if out_dir.exists() {
        if !out_dir.is_dir() {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("解包输出不是目录: {}", out_dir.display()));
        }
        if out_dir
            .read_dir()
            .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?
            .next()
            .is_some()
            && !force
        {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!(
                "目标目录已存在且非空: {}(用 --overwrite 原子替换)",
                out_dir.display()
            ));
        }
    }
    let file = std::fs::File::open(archive_path).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let mut archive = zip::ZipArchive::new(file).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    check_container_comment(archive.comment(), container, archive_path)?;
    crate::xpkg::validate_zip_archive(&mut archive, archive_path)?;
    let parent = out_dir.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let work = tempfile::tempdir_in(parent).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let extracted = work.path().join("content");
    std::fs::create_dir_all(&extracted).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;

    let mut names: Vec<String> = (0..archive.len())
        .map(|index| {
            archive
                .by_index(index)
                .map(|entry| {
                    entry
                        .name()
                        .map(|name| name.to_string())
                        .unwrap_or_default()
                })
                .unwrap_or_default()
        })
        .collect();
    names.sort();
    let mut matched_patterns = vec![false; options.select.len()];
    let mut directories = Vec::new();
    let mut count = 0usize;
    for name in &names {
        let selected = options.select.is_empty()
            || options.select.iter().enumerate().any(|(index, pattern)| {
                if crate::contract::glob_match(pattern, name) {
                    matched_patterns[index] = true;
                    true
                } else {
                    false
                }
            });
        let excluded = options
            .exclude
            .iter()
            .any(|pattern| crate::contract::glob_match(pattern, name));
        if !selected || excluded {
            if !selected && !options.select.is_empty() {
                match options.on_extra.as_str() {
                    "ignore" => {}
                    "warn" => crate::info!("  警告: 未选中成员 {}", name),
                    "error" => {
                        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("存在未选中成员: {}（--on_extra error）", name));
                    }
                    other => return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("未知 on_extra: {}", other)),
                }
            }
            continue;
        }
        let Some(relative) = map_member_name(name, options)? else {
            continue;
        };
        let is_dir = name.ends_with('/');
        let target = extracted.join(&relative);
        if is_dir {
            if options.dirs == "skip" {
                continue;
            }
            std::fs::create_dir_all(&target).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
            #[cfg(unix)]
            if options.mode_source == "fixed" {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755))
                    .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
            }
            directories.push(target);
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        }
        let mut entry = archive
            .by_name(name)
            .map_err(|_| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", format!("归档成员读取失败: {}", name)))?;
        let mut data = Vec::new();
        std::io::copy(&mut entry, &mut data).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        for (pattern, replacement) in &options.substitutions {
            if pattern.is_empty() {
                continue;
            }
            let mut replaced = Vec::with_capacity(data.len());
            let mut index = 0;
            while index < data.len() {
                if index + pattern.len() <= data.len()
                    && &data[index..index + pattern.len()] == pattern.as_slice()
                {
                    replaced.extend_from_slice(replacement);
                    index += pattern.len();
                } else {
                    replaced.push(data[index]);
                    index += 1;
                }
            }
            data = replaced;
        }
        std::fs::write(&target, &data)
            .map_err(|e| XpkgError::io_categorized("E_BUNDLE_FAILED", "bundle", &e, format!("无法写入 {}: {}", target.display(), e)))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = if options.mode_source == "fixed" {
                0o644
            } else {
                entry
                    .unix_mode()
                    .map(crate::xpkg::sanitized_mode)
                    .unwrap_or(0o644)
            };
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode))
                .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        }
        if options.apply_owner {
            if let Some((uid, gid)) = options.owners.get(name) {
                chown_path(&target, *uid, *gid)?;
            }
        }
        count += 1;
    }
    for (index, pattern) in options.select.iter().enumerate() {
        if !matched_patterns[index] {
            match options.on_missing.as_str() {
                "skip" => crate::info!("  警告: 选择模式未匹配任何成员: {}", pattern),
                "error" => return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("选择模式未匹配任何成员: {}", pattern)),
                other => return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("未知 on_missing: {}", other)),
            }
        }
    }
    if options.empty_dirs == "drop" {
        directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
        for directory in directories {
            let _ = std::fs::remove_dir(&directory);
        }
    }
    if out_dir.exists() {
        atomic_exchange(out_dir, &extracted)?;
    } else {
        std::fs::rename(&extracted, out_dir).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    }
    if let Some(parent) = out_dir.parent() {
        crate::atomic_fs::fsync_dir(parent)?;
    }
    Ok(count)
}

fn chown_path(path: &Path, uid: u32, gid: u32) -> Result<()> {
    let current_uid = unsafe { libc::geteuid() };
    let current_gid = unsafe { libc::getegid() };
    if uid == current_uid && gid == current_gid {
        return Ok(());
    }
    let target = std::ffi::CString::new(path.to_string_lossy().as_bytes())
        .map_err(|_| XpkgError::new_categorized("E_BUNDLE_FAILED", "bundle", "路径包含 NUL".to_string()))?;
    let rc = crate::atomic_fs::retry_eintr(|| unsafe { libc::chown(target.as_ptr(), uid, gid) });
    if rc != 0 {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!(
            "无法设置 {} 的 owner {}:{}: {}",
            path.display(),
            uid,
            gid,
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub fn verify_detached_signature(xpse: &Path, trust: &crate::sign::Trust) -> Result<Option<Value>> {
    let sidecar = xpse.with_extension("xpse.sig");
    if !sidecar.is_file() {
        // REV-007：unbundle 是只读例外，但 required 下不得对未签名介质放行。
        if trust.signature.mode == "required" {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", 
                "介质缺少签名且信任策略要求签名(required)；unbundle 拒绝未签名来源".to_string(),
            );
        }
        return Ok(None);
    }
    let metadata: Value = serde_json::from_str(
        &std::fs::read_to_string(&sidecar).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?,
    )
    .map_err(|e| XpkgError::io_categorized("E_BUNDLE_FAILED", "bundle", &e, format!("签名元数据非法: {}", e)))?;
    if metadata["spec"].as_str() != Some(crate::sign::SIGN_SPEC)
        || metadata["type"] != "signature"
        || metadata.get("subject").is_none()
    {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "旧版/扁平签名 sidecar 不受支持；必须使用 xpn/4 subject 信封".to_string());
    }
    let audit = crate::sign::verify_media(xpse, &metadata, trust)?;
    Ok(Some(audit))
}

#[allow(dead_code)]
pub fn run_unbundle(xpse: &Path, out_dir: Option<&Path>, force: bool) -> Result<PathBuf> {
    let trust = crate::sign::load_trust(None)?;
    verify_detached_signature(xpse, &trust)?;
    let sidecar = xpse.with_extension("xpse.sha256");
    if sidecar.is_file() {
        let want = std::fs::read_to_string(&sidecar)
            .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let got = sha256_file(xpse)?;
        if want != got {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("sha256 校验失败: {}", xpse.display()));
        }
        crate::info!("  sha256 校验通过(旁挂 {})", sidecar.display());
    }
    let out = out_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| xpse.with_extension(""));
    let count = extract(xpse, &out, force, Container::Xpse)?;
    crate::info!("  已解包 {} 个成员 → {}", count, out.display());
    Ok(out)
}

#[allow(dead_code)]
pub fn run_unpack(zxp: &Path, out_dir: Option<&Path>, force: bool) -> Result<PathBuf> {
    let out = out_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| zxp.with_extension(""));
    let count = extract(zxp, &out, force, Container::Zxp)?;
    crate::info!("  已解包 {} 个成员 → {}", count, out.display());
    let xpkg_path = out.join(".xpn").join("xpkg.json");
    if xpkg_path.is_file() {
        let xpkg = crate::action::read_json(&xpkg_path)?;
        crate::info!(
            "  包: {} {}",
            xpkg["name"].as_str().unwrap_or("?"),
            xpkg["version"].as_str().unwrap_or("?")
        );
    }
    Ok(out)
}

/// 只读解包的信任状态：解包成功不代表介质可信。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtractTrust {
    Verified,
    Unsigned,
    Unverified,
}

pub struct ExtractReport {
    pub directory: PathBuf,
    /// 解包产生的普通文件（相对输出目录，已排序）。
    pub files: Vec<String>,
    /// 解包产生的符号链接（相对输出目录，已排序）。
    pub links: Vec<String>,
    pub trust: ExtractTrust,
}

fn count_output(directory: &Path) -> (Vec<String>, Vec<String>) {
    let mut files = Vec::new();
    let mut links = Vec::new();
    for entry in walkdir::WalkDir::new(directory).into_iter().flatten() {
        if entry.path() == directory {
            continue;
        }
        let Ok(relative) = entry.path().strip_prefix(directory) else {
            continue;
        };
        let relative = relative.to_string_lossy().to_string();
        if entry.file_type().is_symlink() {
            links.push(relative);
        } else if entry.file_type().is_file() {
            files.push(relative);
        }
    }
    files.sort();
    links.sort();
    (files, links)
}

pub fn run_unbundle_report(
    xpse: &Path,
    out_dir: Option<&Path>,
    force: bool,
    options: &UnpackOptions,
) -> Result<ExtractReport> {
    let trust = crate::sign::load_trust(None)?;
    let audit = verify_detached_signature(xpse, &trust)?;
    let trust_state = if audit.is_some() {
        ExtractTrust::Verified
    } else {
        ExtractTrust::Unsigned
    };
    let sidecar = xpse.with_extension("xpse.sha256");
    if sidecar.is_file() {
        let want = std::fs::read_to_string(&sidecar)
            .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_string();
        let got = sha256_file(xpse)?;
        if want != got {
            return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", format!("sha256 校验失败: {}", xpse.display()));
        }
        crate::info!("  sha256 校验通过(旁挂 {})", sidecar.display());
    }
    let out = out_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| xpse.with_extension(""));
    let count = extract_optioned(xpse, &out, force, Container::Xpse, options)?;
    // 目录介质必须保留已验签源；TrustGate 从 source/source.xpse 读取 contract，
    // 外层目录只作分发副本。
    let source_dir = out.join("source");
    std::fs::create_dir_all(&source_dir).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    std::fs::copy(xpse, source_dir.join("source.xpse")).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    for (extension, name) in [
        ("xpse.sig", "source.xpse.sig"),
        ("xpse.sha256", "source.xpse.sha256"),
    ] {
        let sidecar = xpse.with_extension(extension);
        if sidecar.is_file() {
            std::fs::copy(&sidecar, source_dir.join(name)).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
        }
    }
    let inner = crate::action::read_json(&out.join("media.json"))?;
    if inner["spec"] != SPEC_VERSION || inner["type"] != "media" {
        return crate::xpkg::err_categorized("E_BUNDLE_FAILED", "bundle", "XPSE 缺少有效 media.json".to_string());
    }
    let contract: crate::contract::Contract = serde_json::from_slice(
        &std::fs::read(out.join("contract.json")).map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?,
    )
    .map_err(|e| XpkgError::from_io_error("E_BUNDLE_FAILED", "bundle", &e))?;
    let mut directory_manifest = json!({
        "spec": SPEC_VERSION,
        "type": "unbundle-media",
        "kind": "dir",
        "created_at": inner["created_at"],
        "source": {
            "kind": "xpse",
            "sha256": sha256_file(xpse)?,
            "file": "source/source.xpse",
            "signature_file": "source/source.xpse.sig",
            "sha256_file": "source/source.xpse.sha256",
        },
        "profile": inner["profile"],
        "lock": inner["lock"],
        "index": inner["index"],
        "contract": inner["contract"],
        "deployment_id": contract.deployment_id,
        "packages": inner["packages"],
    });
    if let Some(signature) = audit {
        directory_manifest["signature"] = signature;
    }
    crate::action::write_json_atomic(&out.join("media.json"), &directory_manifest)?;
    crate::info!("  已解包 {} 个成员 → {}", count, out.display());
    let (files, links) = count_output(&out);
    Ok(ExtractReport {
        directory: out,
        files,
        links,
        trust: trust_state,
    })
}

pub fn run_unpack_report(
    zxp: &Path,
    out_dir: Option<&Path>,
    force: bool,
    options: &UnpackOptions,
) -> Result<ExtractReport> {
    let out = out_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| zxp.with_extension(""));
    let count = extract_optioned(zxp, &out, force, Container::Zxp, options)?;
    crate::info!("  已解包 {} 个成员 → {}", count, out.display());
    let (files, links) = count_output(&out);
    // zxp 是散装包，没有可验证的介质签名；只读解包必须标记 unverified。
    Ok(ExtractReport {
        directory: out,
        files,
        links,
        trust: ExtractTrust::Unverified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_replaces_output_as_one_filesystem_operation() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        let extracted = temp.path().join("extracted");
        std::fs::create_dir(&output).unwrap();
        std::fs::create_dir(&extracted).unwrap();
        std::fs::write(output.join("version"), "old").unwrap();
        std::fs::write(extracted.join("version"), "new").unwrap();
        atomic_exchange(&output, &extracted).unwrap();
        assert_eq!(
            std::fs::read_to_string(output.join("version")).unwrap(),
            "new"
        );
        assert_eq!(
            std::fs::read_to_string(extracted.join("version")).unwrap(),
            "old"
        );
    }

    #[test]
    fn journal_fallback_recovers_old_or_keeps_complete_new_output() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        let backup = temp.path().join("output.xpn-unpack-backup-test");
        std::fs::create_dir(&output).unwrap();
        std::fs::write(output.join("version"), "old").unwrap();
        std::fs::rename(&output, &backup).unwrap();
        crate::action::write_json_atomic(
            &unpack_journal_path(&output),
            &json!({"spec": SPEC_VERSION, "type": "unpack-publication", "backup": backup}),
        )
        .unwrap();
        recover_unpack_output(&output).unwrap();
        assert_eq!(
            std::fs::read_to_string(output.join("version")).unwrap(),
            "old"
        );

        let new_output = temp.path().join("new-output");
        std::fs::create_dir(&new_output).unwrap();
        std::fs::write(new_output.join("version"), "new").unwrap();
        let old_backup = temp.path().join("new-output.xpn-unpack-backup-test");
        std::fs::create_dir(&old_backup).unwrap();
        crate::action::write_json_atomic(
            &unpack_journal_path(&new_output),
            &json!({"spec": SPEC_VERSION, "type": "unpack-publication", "backup": old_backup}),
        )
        .unwrap();
        recover_unpack_output(&new_output).unwrap();
        assert_eq!(
            std::fs::read_to_string(new_output.join("version")).unwrap(),
            "new"
        );
        assert!(!old_backup.exists());
    }

    #[test]
    fn failed_exchange_keeps_existing_output_intact() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        std::fs::create_dir(&output).unwrap();
        std::fs::write(output.join("version"), "old").unwrap();
        let missing = temp.path().join("missing");
        assert!(atomic_exchange(&output, &missing).is_err());
        assert_eq!(
            std::fs::read_to_string(output.join("version")).unwrap(),
            "old"
        );
        assert!(!unpack_journal_path(&output).is_file());
    }

    #[test]
    fn invalid_journal_cannot_delete_an_outside_directory() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&output).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("keep"), "safe").unwrap();
        crate::action::write_json_atomic(
            &unpack_journal_path(&output),
            &json!({"spec": SPEC_VERSION, "type": "unpack-publication", "backup": outside}),
        )
        .unwrap();
        assert!(recover_unpack_output(&output).is_err());
        assert_eq!(
            std::fs::read_to_string(outside.join("keep")).unwrap(),
            "safe"
        );
    }

    #[test]
    fn journal_rejects_bad_protocol_fields() {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("output");
        let backup = temp.path().join("output.xpn-unpack-backup-test");
        std::fs::create_dir(&output).unwrap();
        std::fs::create_dir(&backup).unwrap();
        for value in [
            json!({"spec": "xpn/1", "type": "unpack-publication", "backup": backup}),
            json!({"spec": SPEC_VERSION, "type": "unpack-publication", "backup": backup, "extra": true}),
        ] {
            crate::action::write_json_atomic(&unpack_journal_path(&output), &value).unwrap();
            assert!(recover_unpack_output(&output).is_err());
            assert!(backup.is_dir());
        }
    }
}
