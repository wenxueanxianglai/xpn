//! xpn pack:.zxp 打包(确定性 zip)。

use crate::xpkg::{
    load_xpkg, pkg_filename, validate_link_target, validate_payload_path, Result, Xpkg,
    XpkgError, CONTAINER_ZXP,
};
use serde::Serialize;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Serialize)]
struct Hashes {
    algorithm: String,
    files: BTreeMap<String, String>,
    links: BTreeMap<String, String>,
}

type PayloadFiles = Vec<(String, PathBuf)>;
type PayloadLinks = BTreeMap<String, String>;
type CollectedPayload = (PayloadFiles, PayloadLinks, PathBuf);
type OptionalPayload = (PayloadFiles, PayloadLinks, Option<PathBuf>);

/// D01：严格读取 ELF 头并映射声明架构；非 ELF 文件（脚本/资源）返回 None。
fn inspect_elf_arch(path: &Path) -> Result<Option<&'static str>> {
    let mut file = std::fs::File::open(path)
        .map_err(|e| XpkgError::io_categorized("E_PACK_FAILED", "pack", &e, format!("读取 {} 失败: {}", path.display(), e)))?;
    let mut header = [0u8; 64];
    let mut filled = 0usize;
    while filled < header.len() {
        let count = file
            .read(&mut header[filled..])
            .map_err(|e| XpkgError::io_categorized("E_PACK_FAILED", "pack", &e, format!("读取 {} 失败: {}", path.display(), e)))?;
        if count == 0 {
            break;
        }
        filled += count;
    }
    if filled < 4 || header[..4] != *b"\x7fELF" {
        return Ok(None);
    }
    if filled < 20 {
        return Err(XpkgError::new_categorized("E_PACK_FAILED", "pack", format!(
            "ELF 文件头截断，无法安全解析架构: {}",
            path.display()
        )));
    }
    let class = header[4];
    let data = header[5];
    let required = match class {
        1 => 52,
        2 => 64,
        _ => {
            return Err(XpkgError::new_categorized("E_PACK_FAILED", "pack", format!(
                "ELF class 非法（{}），无法安全解析架构: {}",
                class,
                path.display()
            )))
        }
    };
    if filled < required {
        return Err(XpkgError::new_categorized("E_PACK_FAILED", "pack", format!(
            "ELF 文件头截断（{} < {}），无法安全解析架构: {}",
            filled,
            required,
            path.display()
        )));
    }
    let machine = match data {
        1 => u16::from_le_bytes([header[18], header[19]]),
        2 => u16::from_be_bytes([header[18], header[19]]),
        _ => {
            return Err(XpkgError::new_categorized("E_PACK_FAILED", "pack", format!(
                "ELF data 编码非法（{}），无法安全解析架构: {}",
                data,
                path.display()
            )))
        }
    };
    match machine {
        62 => Ok(Some("amd64")),
        183 => Ok(Some("arm64")),
        other => Err(XpkgError::new_categorized("E_PACK_FAILED", "pack", format!(
            "ELF 架构未知（e_machine={}），无法安全解析: {}",
            other,
            path.display()
        ))),
    }
}

pub struct PackOptions<'a> {
    pub source: &'a Path,
    pub stage: Option<&'a Path>,
    pub build_pointer: Option<&'a Path>,
    pub arch: &'a str,
    pub out_dir: Option<&'a Path>,
    pub command: Option<serde_json::Value>,
    pub build_environment_sha256: Option<String>,
}

/// 文本文件判断(与 Python 版一致:按是否含 NUL 与常见扩展)
/// 收集 payload:rel 路径 → (来源路径, 内容, 可执行位)。
/// 返回 (files, links, payload_root)
fn collect_payload_dir(dir: &Path) -> Result<CollectedPayload> {
    let mut files = Vec::new();
    let mut links = BTreeMap::new();
    for entry in WalkDir::new(dir).sort_by_file_name() {
        let entry = entry.map_err(|e| XpkgError::io_categorized("E_PACK_FAILED", "pack", &e, format!("遍历失败: {}", e)))?;
        let path = entry.path();
        let rel = path
            .strip_prefix(dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.is_empty() {
            continue;
        }
        validate_payload_path(&rel)?;
        let ft = entry.file_type();
        if ft.is_symlink() {
            let target = std::fs::read_link(path)
                .map_err(|e| XpkgError::io_categorized("E_PACK_FAILED", "pack", &e, format!("读取链接失败 {}: {}", rel, e)))?;
            let target = target.to_string_lossy().to_string();
            validate_link_target(&rel, &target)?;
            links.insert(rel, target);
        } else if ft.is_file() {
            files.push((rel, path.to_path_buf()));
        }
    }
    Ok((files, links, dir.to_path_buf()))
}

pub fn run_pack(opts: &PackOptions) -> Result<PathBuf> {
    let xpkg = load_xpkg(&opts.source.join("xpkg.json"))?;
    let build_id = crate::xpkg::default_build_id(&xpkg);
    let arch = if opts.arch.is_empty() {
        host_arch()
    } else {
        opts.arch.to_string()
    };
    let action_scope = opts
        .source
        .join("xpn_out/build")
        .join(&xpkg.name)
        .join(&xpkg.version)
        .join(&build_id);
    let mut stage = opts.stage.map(Path::to_path_buf);
    let mut parent = None;
    let mut build_environment_sha256 = opts.build_environment_sha256.clone();
    let lock = Some(action_scope.join("action.lock"));
    if stage.is_none() && opts.build_pointer.is_none() {
        let mut current = Some(opts.source.to_path_buf());
        let mut found = None;
        while let Some(directory) = current {
            let scope = directory
                .join("xpn_out/build")
                .join(&xpkg.name)
                .join(&xpkg.version)
                .join(&build_id);
            let successful = scope.join("successful.json");
            if successful.is_file() {
                let pointer = crate::action::pointer_with_recovery(&successful)?;
                let operation_path = pointer["operation"]
                    .as_str()
                    .ok_or_else(|| XpkgError::new_categorized("E_PACK_FAILED", "pack", "build 成功指针缺少 operation".to_string()))?;
                let record = crate::action::read_json(Path::new(operation_path))?;
                if record != pointer["record"] {
                    return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", "build 成功指针与磁盘 operation 记录不一致".to_string());
                }
                if pointer["output"]["build_config_hash"] != crate::xpkg::build_config_hash(&xpkg)
                    || pointer["output"]["arch"].as_str() != Some(arch.as_str())
                    || record["input"]["xpkg_sha256"]
                        != crate::xpkg::sha256_file(&opts.source.join("xpkg.json"))?
                {
                    return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
                        "build 成功记录与当前 xpkg/arch 不符: {}",
                        xpkg.name
                    ));
                }
                let resolved_stage = PathBuf::from(
                    pointer["output"]["stage"]
                        .as_str()
                        .ok_or_else(|| XpkgError::new_categorized("E_PACK_FAILED", "pack", "build 成功指针缺少 stage".to_string()))?,
                );
                let expected = pointer["output"]["stage_sha256"]
                    .as_str()
                    .filter(|value| !value.is_empty())
                    .ok_or_else(|| XpkgError::new_categorized("E_PACK_FAILED", "pack", "build 成功指针缺少 stage_sha256".to_string()))?;
                if stage_tree_sha256(&resolved_stage)? != expected {
                    return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
                        "build 成功记录的 stage 摘要与当前 stage 不一致: {}",
                        xpkg.name
                    ));
                }
                parent = Some(pointer["operate_id"]
                    .as_str()
                    .ok_or_else(|| XpkgError::new_categorized("E_PACK_FAILED", "pack", "build 成功指针缺少 operate_id".to_string()))?
                    .to_string());
                build_environment_sha256 = pointer["output"]["build_environment_sha256"]
                    .as_str()
                    .map(str::to_string);
                stage = Some(resolved_stage);
                found = Some(());
                break;
            }
            current = directory.parent().map(Path::to_path_buf);
        }
        if found.is_none() && !source_has_payload(opts.source, &xpkg) {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
                "没有成功 build 记录: {} {};请先执行 xpn build --in <项目目录>",
                xpkg.name, build_id
            ));
        }
    }
    if let Some(pointer_path) = opts.build_pointer {
        let pointer = crate::action::pointer_with_recovery(pointer_path)?;
        let operation_path = pointer["operation"]
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_PACK_FAILED", "pack", "显式 build 指针缺少 operation".to_string()))?;
        let record = crate::action::read_json(Path::new(operation_path))?;
        if record != pointer["record"] {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
                "显式 build 指针与磁盘 operation 记录不一致: {}",
                pointer_path.display()
            ));
        }
        if pointer["output"]["build_config_hash"] != crate::xpkg::build_config_hash(&xpkg)
            || pointer["output"]["arch"].as_str() != Some(arch.as_str())
            || record["input"]["xpkg_sha256"]
                != crate::xpkg::sha256_file(&opts.source.join("xpkg.json"))?
        {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
                "显式 build 指针与当前 xpkg/arch 不符: {}",
                pointer_path.display()
            ));
        }
        let resolved_stage = PathBuf::from(
            pointer["output"]["stage"]
                .as_str()
                .ok_or_else(|| XpkgError::new_categorized("E_PACK_FAILED", "pack", "显式 build 指针缺少 stage".to_string()))?,
        );
        let expected = pointer["output"]["stage_sha256"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| XpkgError::new_categorized("E_PACK_FAILED", "pack", "显式 build 指针缺少 stage_sha256".to_string()))?;
        if stage_tree_sha256(&resolved_stage)? != expected {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
                "显式 build 指针 stage 摘要不符: {}",
                pointer_path.display()
            ));
        }
        parent = Some(pointer["operate_id"]
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_PACK_FAILED", "pack", "显式 build 指针缺少 operate_id".to_string()))?
            .to_string());
        build_environment_sha256 = pointer["output"]["build_environment_sha256"]
            .as_str()
            .map(str::to_string);
        stage = Some(resolved_stage);
    }
    let out_dir = opts
        .out_dir
        .map(Path::to_path_buf)
        .unwrap_or_else(|| opts.source.join("xpn_out/dist"));
    let mut action = crate::action::Action::new(
        &opts.source.join("xpn_out"),
        "pack",
        serde_json::json!({
            "source": opts.source, "stage": stage, "name": xpkg.name, "version": xpkg.version,
            "build_id": build_id, "arch": arch, "parent_operate_id": parent, "command": opts.command,
        }),
        lock,
    )?;
    let options = PackOptions {
        source: opts.source,
        stage: stage.as_deref(),
        build_pointer: opts.build_pointer,
        arch: &arch,
        out_dir: opts.out_dir,
        command: opts.command.clone(),
        build_environment_sha256,
    };
    match run_pack_inner(&options) {
        Ok((package, mut publication)) => {
            let output = serde_json::json!({"package": package, "sha256": crate::xpkg::sha256_file(&package)?});
            let pointer = out_dir
                .parent()
                .unwrap()
                .join("pack")
                .join(&xpkg.name)
                .join(&xpkg.version)
                .join(build_id)
                .join("successful.json");
            publication.protect(&[
                action.record_path().to_path_buf(),
                action.result_path(),
                pointer.clone(),
            ])?;
            action.succeed_and_publish(output, &pointer)?;
            publication.commit()?;
            action.complete();
            Ok(package)
        }
        Err(error) => {
            action.fail(&error);
            Err(error)
        }
    }
}

fn stage_tree_sha256(root: &Path) -> Result<String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut entries = Vec::new();
    for entry in WalkDir::new(root).follow_links(false).sort_by_file_name() {
        let entry = entry.map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if relative.is_empty() {
            continue;
        }
        let metadata =
            std::fs::symlink_metadata(entry.path()).map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
        let mode = metadata.permissions().mode() & 0o7777;
        let uid = metadata.uid();
        let gid = metadata.gid();
        if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(entry.path())
                .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?
                .to_string_lossy()
                .to_string();
            entries.push(serde_json::json!({
                "path": relative, "kind": "symlink", "target": target,
                "mode": mode, "uid": uid, "gid": gid,
            }));
        } else if metadata.is_file() {
            entries.push(serde_json::json!({
                "path": relative,
                "kind": "file",
                "sha256": crate::xpkg::sha256_file(entry.path())?,
                "mode": mode, "uid": uid, "gid": gid,
            }));
        } else if metadata.is_dir() {
            entries.push(serde_json::json!({
                "path": relative, "kind": "dir", "mode": mode, "uid": uid, "gid": gid,
            }));
        }
    }
    let text = serde_json::to_string(&serde_json::json!({ "entries": entries }))
        .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
    Ok(crate::xpkg::sha256_bytes(text.as_bytes()))
}

fn source_has_payload(source: &Path, xpkg: &crate::xpkg::Xpkg) -> bool {
    source.join("payload").is_dir() || xpkg.pkg_type == "meta"
}

fn run_pack_inner(opts: &PackOptions) -> Result<(PathBuf, crate::action::Publication)> {
    let source = opts.source;
    if !source.join("xpkg.json").is_file() {
        return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
            "--in 指向的目录不是 xpn 项目(缺少 xpkg.json): {}",
            source.display()
        ));
    }
    let mut xpkg = load_xpkg(&source.join("xpkg.json"))?;
    for member in xpkg.hooks.values() {
        if !source.join(member).is_file() {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!("hooks 声明的脚本不存在: {}", member));
        }
    }
    let arch = if opts.arch.is_empty() {
        host_arch()
    } else {
        opts.arch.to_string()
    };
    xpkg.arch = Some(arch.clone());
    xpkg.build_id = Some(crate::xpkg::default_build_id(&xpkg));
    xpkg.build_config_hash = Some(crate::xpkg::build_config_hash(&xpkg));
    if xpkg.build_environment_sha256.is_none() {
        xpkg.build_environment_sha256 = opts.build_environment_sha256.clone();
    }
    // C-DEC-04：ROS 包必须携带 64-hex build_environment_sha256；非 ROS 缺省。
    let is_ros = xpkg.pkg_type == "ros" || xpkg.build_system.as_deref() == Some("colcon");
    match &xpkg.build_environment_sha256 {
        Some(value)
            if !(value.len() == 64
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))) =>
        {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", "build_environment_sha256 必须为 64-hex 小写".to_string());
        }
        None if is_ros => {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", "ROS 包缺少 D15 build_environment_sha256".to_string());
        }
        _ => {}
    }

    // payload 来源:--stage > stage 约定 > 源码 payload/ > meta 空。
    // stage 直接就是单包安装前缀镜像,不再推导部署子树。
    let stage_dir = opts.stage.map(|s| s.to_path_buf());
    let (mut file_list, mut links, payload_root): OptionalPayload = if let Some(stage) = stage_dir {
        if !stage.is_dir() {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!("stage 目录不存在: {}", stage.display()));
        }
        let (f, l, root) = collect_payload_dir(&stage)?;
        // stage 已直接对应 payload,不再做部署前缀截取。
        (f, l, Some(root))
    } else if source.join("payload").is_dir() {
        let (f, l, root) = collect_payload_dir(&source.join("payload"))?;
        (f, l, Some(root))
    } else if xpkg.pkg_type == "meta" {
        (Vec::new(), BTreeMap::new(), None)
    } else {
        return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
            "无可用 payload:未指定 stage,且 {} 无 payload/ 目录;请先执行 xpn build",
            source.display()
        ));
    };

    if !xpkg.exclude_paths.is_empty() {
        for excluded in &xpkg.exclude_paths {
            validate_payload_path(excluded.trim_end_matches('/'))?;
        }
        let before = file_list.len() + links.len();
        file_list.retain(|(rel, _)| {
            !xpkg.exclude_paths.iter().any(|excluded| {
                if excluded.ends_with('/') {
                    rel.starts_with(excluded)
                } else {
                    rel == excluded
                }
            })
        });
        links.retain(|rel, _| {
            !xpkg.exclude_paths.iter().any(|excluded| {
                if excluded.ends_with('/') {
                    rel.starts_with(excluded)
                } else {
                    rel == excluded
                }
            })
        });
        crate::log::verbose(&format!(
            "exclude_paths 排除 {} 个条目",
            before - file_list.len() - links.len()
        ));
    }

    for rel in &xpkg.conffiles {
        if !file_list.iter().any(|(path, _)| path == rel) {
            return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!("conffiles 未指向包内普通文件: {}", rel));
        }
    }

    crate::log::verbose(&format!(
        "payload: {} 个文件, {} 个符号链接{}",
        file_list.len(),
        links.len(),
        payload_root
            .as_ref()
            .map(|r| format!(" (根: {})", r.display()))
            .unwrap_or_default()
    ));

    // 类型意图校验(警告级)
    let names: Vec<&str> = file_list.iter().map(|(r, _)| r.as_str()).collect();
    match xpkg.pkg_type.as_str() {
        "shared_library"
            if !names
                .iter()
                .any(|f| f.ends_with(".so") || f.contains(".so.")) =>
        {
            crate::info!("  警告: type=shared_library 但 payload 中没有 .so")
        }
        "static_library" if !names.iter().any(|f| f.ends_with(".a")) => {
            crate::info!("  警告: type=static_library 但 payload 中没有 .a")
        }
        _ => {}
    }

    // D01：具体架构包中所有 ELF 必须可安全解析且架构一致；非 ELF 脚本/资源允许。
    if arch != "all" {
        for (rel, path) in &file_list {
            if let Some(actual) = inspect_elf_arch(path)? {
                if actual != arch {
                    return crate::xpkg::err_categorized("E_PACK_FAILED", "pack", format!(
                        "ELF 架构与声明不符: {} 声明 {} 实际 {}",
                        rel, arch, actual
                    ));
                }
            }
        }
    }

    // 逐文件重定位到临时 payload，写 zip 时再流式读取。
    let transformed = tempfile::tempdir().map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
    let mut payloads: BTreeMap<String, (PathBuf, u32)> = BTreeMap::new();
    let mut hashes = Hashes {
        algorithm: "sha256".to_string(),
        files: BTreeMap::new(),
        links: links.clone(),
    };
    let mut reloc_count = 0;
    let prefix_root_str = payload_root
        .as_ref()
        .map(|p| p.to_string_lossy().to_string());
    for (rel, path) in &file_list {
        let mut input = std::fs::File::open(path)
            .map_err(|e| XpkgError::io_categorized("E_PACK_FAILED", "pack", &e, format!("读取 {} 失败: {}", path.display(), e)))?;
        let inspection = crate::xpkg::inspect_stream(
            &mut input,
            crate::xpkg::MAX_ARCHIVE_MEMBER_SIZE,
            &mut 0,
            true,
        )?;
        let mode = std::fs::metadata(path)
            .map(|m| {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    m.permissions().mode() & 0o111 != 0
                }
                #[cfg(not(unix))]
                {
                    false
                }
            })
            .unwrap_or(false);
        let target = transformed.path().join(rel);
        std::fs::create_dir_all(target.parent().unwrap()).map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
        let mut input = std::fs::File::open(path)
            .map_err(|e| XpkgError::io_categorized("E_PACK_FAILED", "pack", &e, format!("读取 {} 失败: {}", path.display(), e)))?;
        let mut output = std::fs::File::create(&target).map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
        let replacements = if inspection.is_text {
            prefix_root_str
                .as_ref()
                .map(|root| vec![(root.as_bytes(), b"@XPN_PREFIX@".as_slice())])
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        let outcome = crate::xpkg::replace_stream(&mut input, &mut output, &replacements)?;
        if outcome.replacements > 0 {
            reloc_count += 1;
        }
        hashes.files.insert(rel.clone(), outcome.sha256);
        payloads.insert(rel.clone(), (target, if mode { 0o755 } else { 0o644 }));
    }
    if reloc_count > 0 {
        crate::info!("  路径重定位 {} 个文件", reloc_count);
    }
    let exec_count = payloads.values().filter(|(_, m)| *m == 0o755).count();
    if xpkg.pkg_type == "executable" && exec_count == 0 {
        crate::info!("  警告: type=executable 但 payload 中没有带可执行位的文件");
    }
    crate::log::verbose(&format!("可执行文件 {} 个", exec_count));

    // 写出 .zxp(确定性:成员排序、时间戳归零、权限位)
    let out_dir = opts
        .out_dir
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| source.join("xpn_out").join("dist"));
    std::fs::create_dir_all(&out_dir)
        .map_err(|e| XpkgError::io_categorized("E_PACK_FAILED", "pack", &e, format!("无法创建 {}: {}", out_dir.display(), e)))?;
    let out_file = out_dir.join(pkg_filename(&xpkg, &arch));
    let temp_file = out_file.with_extension(format!("zxp.tmp-{}", crate::action::operation_id()?));
    if let Err(error) = write_zxp(&temp_file, &xpkg, &hashes, &payloads, &links, source) {
        let _ = std::fs::remove_file(&temp_file);
        return Err(error);
    }
    let publication =
        crate::action::publish_guard(&source.join("xpn_out"), &[(temp_file, out_file.clone())])?;
    crate::info!("  已生成: {}", out_file.display());
    Ok((out_file, publication))
}

fn write_zxp(
    out_file: &Path,
    xpkg: &Xpkg,
    hashes: &Hashes,
    payloads: &BTreeMap<String, (PathBuf, u32)>,
    links: &BTreeMap<String, String>,
    source: &Path,
) -> Result<()> {
    let file = std::fs::File::create(out_file)
        .map_err(|e| XpkgError::io_categorized("E_PACK_FAILED", "pack", &e, format!("无法创建 {}: {}", out_file.display(), e)))?;
    let mut zip = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .last_modified_time(zip::DateTime::default());

    // .xpn/xpkg.json 必须是第一个成员
    let meta = serde_json::to_string_pretty(xpkg).unwrap() + "\n";
    zip.start_file(".xpn/xpkg.json", options.unix_permissions(0o644))
        .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
    zip.write_all(meta.as_bytes())
        .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;

    let hashes_text = serde_json::to_string_pretty(hashes).unwrap() + "\n";
    zip.start_file(".xpn/hashes.json", options.unix_permissions(0o644))
        .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
    zip.write_all(hashes_text.as_bytes())
        .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;

    // hooks(若有)
    let hooks_dir = source.join("hooks");
    if hooks_dir.is_dir() {
        let mut hook_files: Vec<_> = std::fs::read_dir(&hooks_dir)
            .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .collect();
        hook_files.sort();
        for hook in hook_files {
            if !hook.is_file() {
                continue;
            }
            let name = format!("hooks/{}", hook.file_name().unwrap().to_string_lossy());
            zip.start_file(name, options.unix_permissions(0o755))
                .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
            zip.write_all(&std::fs::read(&hook).map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?)
                .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
        }
    }

    // payload(成员按 rel 排序)
    for (rel, (path, mode)) in payloads {
        zip.start_file(format!("payload/{}", rel), options.unix_permissions(*mode))
            .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
        let mut input = std::fs::File::open(path).map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
        std::io::copy(&mut input, &mut zip).map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
    }
    for (rel, target) in links {
        zip.add_symlink(
            format!("payload/{}", rel),
            target,
            options.unix_permissions(0o755),
        )
        .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
    }

    zip.set_comment(CONTAINER_ZXP.to_string())
        .map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
    zip.finish().map_err(|e| XpkgError::from_io_error("E_PACK_FAILED", "pack", &e))?;
    Ok(())
}

pub fn host_arch() -> String {
    match std::env::consts::ARCH {
        "x86_64" => "amd64".to_string(),
        "aarch64" => "arm64".to_string(),
        other => other.to_string(),
    }
}

/// 发现模式:目录下递归找所有含 xpkg.json 的项目。
pub fn discover_projects(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in WalkDir::new(root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.file_name() != "xpn_out" && e.file_name() != ".git")
        .flatten()
    {
        if entry.file_name() == "xpkg.json" {
            if let Some(parent) = entry.path().parent() {
                found.push(parent.to_path_buf());
            }
        }
    }
    found.sort();
    found
}
