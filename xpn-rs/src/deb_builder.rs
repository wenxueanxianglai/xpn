//! 统一 DEB 构造器：deploy/apply/install 与独立 strategy 共用同一实现与规范模型。

use crate::contract::Contract;
use crate::xpkg;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct DebPayloadEntry {
    pub path: String,
    pub kind: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub target: Option<String>,
    pub data: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct DebBuildSpec {
    pub package: String,
    pub version: String,
    pub architecture: String,
    pub maintainer: String,
    pub description: String,
    pub section: String,
    pub priority: String,
    pub depends: Option<String>,
    pub conffiles: Vec<String>,
    pub instance_id: String,
    pub logical_prefix: String,
    pub pkg_type: String,
    pub scope: Option<String>,
    pub codename: String,
    pub deployment_id: String,
    pub entries: Vec<DebPayloadEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DebArchiveEntry {
    pub layer: String,
    pub path: String,
    pub kind: String,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub sha256: Option<String>,
    pub target: Option<String>,
}

struct TarMember {
    path: String,
    kind: String,
    mode: u32,
    uid: u32,
    gid: u32,
    target: Option<String>,
    data: Option<Vec<u8>>,
}

fn fail(code: &str, category: &str, message: impl Into<String>) -> xpkg::XpkgError {
    xpkg::XpkgError::new_categorized(code, category, message.into())
}

fn validate_control_line(value: &str, field: &str, code: &str, category: &str) -> xpkg::Result<()> {
    if value.contains('\n') || value.contains('\r') {
        return Err(fail(code, category, format!("deb control 字段 {} 不得包含换行", field)));
    }
    Ok(())
}

fn normalize_archive_path(path: &str) -> String {
    let mut value = path.trim();
    while let Some(rest) = value.strip_prefix("./") {
        value = rest;
    }
    value.trim_matches('/').to_string()
}

fn sort_archive_entries(entries: &mut [DebArchiveEntry]) {
    entries.sort_by(|left, right| {
        let rank = |layer: &str| if layer == "data" { 0 } else { 1 };
        (rank(&left.layer), left.path.as_str()).cmp(&(rank(&right.layer), right.path.as_str()))
    });
}

fn render_control(spec: &DebBuildSpec, code: &str, category: &str) -> xpkg::Result<String> {
    let fields = [
        ("Package", spec.package.as_str()),
        ("Version", spec.version.as_str()),
        ("Architecture", spec.architecture.as_str()),
        ("Maintainer", spec.maintainer.as_str()),
        ("Section", spec.section.as_str()),
        ("Priority", spec.priority.as_str()),
        ("Description", spec.description.as_str()),
        ("XS-Xpn-Type", spec.pkg_type.as_str()),
        ("XS-Xpn-Prefix", spec.logical_prefix.as_str()),
        ("XS-Xpn-Codename", spec.codename.as_str()),
        ("XS-Xpn-Instance", spec.instance_id.as_str()),
        ("XPN-Deployment-Id", spec.deployment_id.as_str()),
    ];
    for (name, value) in fields {
        validate_control_line(value, name, code, category)?;
    }
    if let Some(depends) = &spec.depends {
        validate_control_line(depends, "Depends", code, category)?;
    }
    let mut lines = vec![
        format!("Package: {}", spec.package),
        format!("Version: {}", spec.version),
        format!("Architecture: {}", spec.architecture),
        format!("Maintainer: {}", spec.maintainer),
        format!("Section: {}", spec.section),
        format!("Priority: {}", spec.priority),
    ];
    if let Some(depends) = spec.depends.as_deref().filter(|value| !value.is_empty()) {
        lines.push(format!("Depends: {}", depends));
    }
    lines.push(format!("Description: {}", spec.description));
    lines.push(format!("XS-Xpn-Type: {}", spec.pkg_type));
    lines.push(format!("XS-Xpn-Prefix: {}", spec.logical_prefix));
    lines.push(format!("XS-Xpn-Codename: {}", spec.codename));
    lines.push(format!("XS-Xpn-Instance: {}", spec.instance_id));
    if let Some(scope) = &spec.scope {
        lines.push(format!("XS-Xpn-Scope: {}", scope));
    }
    lines.push(format!("XPN-Deployment-Id: {}", spec.deployment_id));
    Ok(lines.join("\n") + "\n")
}

fn render_conffiles(conffiles: &[String], code: &str, category: &str) -> xpkg::Result<Option<String>> {
    if conffiles.is_empty() {
        return Ok(None);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut text = String::new();
    for path in conffiles {
        validate_control_line(path, "conffiles", code, category)?;
        if !path.starts_with('/') || !seen.insert(path.as_str()) {
            return Err(fail(code, category, format!("deb conffiles 路径非法或重复: {}", path)));
        }
        text.push_str(path);
        text.push('\n');
    }
    Ok(Some(text))
}

pub(crate) fn validate_entry_path(path: &str, code: &str, category: &str) -> xpkg::Result<String> {
    let normalized = normalize_archive_path(path);
    if normalized.is_empty() || normalized.starts_with('/') {
        return Err(fail(code, category, format!("deb 条目路径非法: {}", path)));
    }
    for component in normalized.split('/') {
        if component.is_empty() || component == "." || component == ".." {
            return Err(fail(code, category, format!("deb 条目路径非法: {}", path)));
        }
    }
    Ok(normalized)
}

fn archive_entry_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "file" => Some("file"),
        "dir" | "directory" => Some("dir"),
        "link" | "symlink" => Some("link"),
        _ => None,
    }
}

fn parent_archive_paths(path: &str) -> Vec<String> {
    let parts: Vec<&str> = path.split('/').collect();
    (1..parts.len()).map(|end| parts[..end].join("/")).collect()
}

/// 统一补齐 DEB 归档所需的祖先目录条目：
/// - 逻辑前缀本身使用 Contract 中实例根目录属性（缺失时 0755 0:0）；
/// - 逻辑前缀之上的系统祖先目录（如 `opt`）使用 0755 0:0；
/// - 逻辑前缀内部目录必须由 Contract directories 提供属性，避免静默篡改权限；
/// - 文件/链接与目录同路径、重复路径、属性冲突均按既有 DEB 错误合同拒绝。
#[allow(clippy::result_large_err)]
pub(crate) fn complete_deb_entries(
    entries: Vec<DebPayloadEntry>,
    logical_prefix: &str,
    declared_dirs: &BTreeMap<String, (u32, u32, u32)>,
    code: &str,
    category: &str,
) -> xpkg::Result<Vec<DebPayloadEntry>> {
    let raw_prefix = normalize_archive_path(logical_prefix);
    let prefix = if raw_prefix.is_empty() {
        String::new()
    } else {
        validate_entry_path(logical_prefix, code, category)?
    };
    let mut by_path: BTreeMap<String, DebPayloadEntry> = BTreeMap::new();
    for mut entry in entries {
        let path = validate_entry_path(&entry.path, code, category)?;
        let kind = archive_entry_kind(&entry.kind).ok_or_else(|| {
            fail(
                code,
                category,
                format!("deb 条目类型非法: {} {}", entry.kind, path),
            )
        })?;
        if by_path.contains_key(&path) {
            return Err(fail(code, category, format!("deb 条目重复: {}", path)));
        }
        entry.path = path;
        entry.kind = kind.to_string();
        by_path.insert(entry.path.clone(), entry);
    }
    for (path, entry) in &by_path {
        if entry.kind != "dir" {
            continue;
        }
        if let Some(declared) = declared_dirs.get(path) {
            let existing_attrs = (entry.mode & 0o7777, entry.uid, entry.gid);
            if existing_attrs != *declared {
                return Err(fail(code, category, format!("deb 目录属性冲突: {}", path)));
            }
        }
    }
    let mut required: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    if !prefix.is_empty() {
        required.insert(prefix.clone());
        required.extend(parent_archive_paths(&prefix));
    }
    for path in by_path.keys() {
        required.extend(parent_archive_paths(path));
    }
    for directory in required {
        if let Some(existing) = by_path.get(&directory) {
            if existing.kind != "dir" {
                return Err(fail(
                    code,
                    category,
                    format!(
                        "deb 路径冲突: 目录 {} 与非目录条目 {} 冲突",
                        directory, existing.path
                    ),
                ));
            }
            if let Some(declared) = declared_dirs.get(&directory) {
                let existing_attrs = (existing.mode & 0o7777, existing.uid, existing.gid);
                if existing_attrs != *declared {
                    return Err(fail(
                        code,
                        category,
                        format!("deb 目录属性冲突: {}", directory),
                    ));
                }
            }
            continue;
        }
        let inside_prefix = if prefix.is_empty() {
            true
        } else {
            directory.starts_with(&format!("{}/", prefix))
        };
        let attributes = if !prefix.is_empty() && directory == prefix {
            declared_dirs
                .get(&directory)
                .copied()
                .unwrap_or((0o755, 0, 0))
        } else if inside_prefix {
            declared_dirs.get(&directory).copied().ok_or_else(|| {
                fail(
                    code,
                    category,
                    format!("Contract directories 缺少父目录属性: {}", directory),
                )
            })?
        } else {
            declared_dirs
                .get(&directory)
                .copied()
                .unwrap_or((0o755, 0, 0))
        };
        by_path.insert(
            directory.clone(),
            DebPayloadEntry {
                path: directory,
                kind: "dir".to_string(),
                mode: attributes.0,
                uid: attributes.1,
                gid: attributes.2,
                target: None,
                data: None,
            },
        );
    }
    Ok(by_path.into_values().collect())
}

fn member_expected(layer: &str, member: &TarMember) -> Option<DebArchiveEntry> {
    let path = normalize_archive_path(&member.path);
    if path.is_empty() || path == "." {
        return None;
    }
    let (size, sha256) = match member.kind.as_str() {
        "file" => {
            let data = member.data.as_deref().unwrap_or(&[]);
            (data.len() as u64, Some(xpkg::sha256_bytes(data)))
        }
        _ => (0, None),
    };
    Some(DebArchiveEntry {
        layer: layer.to_string(),
        path,
        kind: member.kind.clone(),
        mode: member.mode & 0o7777,
        uid: member.uid,
        gid: member.gid,
        size,
        sha256,
        target: member.target.clone(),
    })
}

fn expected_entries(members: &[TarMember], controls: &[TarMember]) -> Vec<DebArchiveEntry> {
    let mut entries: Vec<DebArchiveEntry> = members
        .iter()
        .filter_map(|member| member_expected("data", member))
        .collect();
    entries.extend(controls.iter().filter_map(|member| member_expected("control", member)));
    sort_archive_entries(&mut entries);
    entries
}

fn put_tar_number(field: &mut [u8], value: u64) {
    let width = field.len();
    let octal_limit = 8u64.pow((width - 1) as u32);
    if value < octal_limit {
        let text = format!("{:0width$o}\0", value, width = width - 1);
        field.copy_from_slice(text.as_bytes());
        return;
    }
    let big = value.to_be_bytes();
    let offset = width.saturating_sub(big.len());
    for (index, slot) in field.iter_mut().enumerate() {
        *slot = if index < offset {
            0
        } else {
            big[index - offset]
        };
    }
    field[0] |= 0x80;
}

fn tar_name_parts(name: &str, code: &str, category: &str) -> xpkg::Result<(String, String)> {
    let bytes = name.as_bytes();
    if bytes.len() <= 100 {
        return Ok((name.to_string(), String::new()));
    }
    for split in (1..name.len()).rev() {
        if name.as_bytes()[split] == b'/' {
            let prefix = &name[..split];
            let suffix = &name[split + 1..];
            if prefix.len() <= 155 && suffix.len() <= 100 && !suffix.is_empty() {
                return Ok((suffix.to_string(), prefix.to_string()));
            }
        }
    }
    Err(fail(code, category, format!("归档路径过长，无法写入 USTAR 头: {}", name)))
}

fn write_tar(target: &Path, members: &[TarMember], code: &str, category: &str) -> xpkg::Result<()> {
    let mut output = File::create(target)
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    for member in members {
        let kind = member.kind.as_str();
        let archive_name = if kind == "directory" {
            if member.path == "." {
                "./".to_string()
            } else {
                format!("{}/", member.path.trim_end_matches('/'))
            }
        } else {
            member.path.clone()
        };
        let (name, prefix) = tar_name_parts(&archive_name, code, category)?;
        let mut header = [0u8; 512];
        header[..name.len()].copy_from_slice(name.as_bytes());
        if !prefix.is_empty() {
            header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
        }
        put_tar_number(&mut header[100..108], (member.mode & 0o7777) as u64);
        put_tar_number(&mut header[108..116], member.uid as u64);
        put_tar_number(&mut header[116..124], member.gid as u64);
        let data = member.data.as_deref().unwrap_or(&[]);
        let size = if kind == "file" { data.len() as u64 } else { 0 };
        put_tar_number(&mut header[124..136], size);
        put_tar_number(&mut header[136..148], 0);
        header[148..156].fill(b' ');
        let typeflag = match kind {
            "file" => b'0',
            "directory" => b'5',
            "symlink" => b'2',
            other => return Err(fail(code, category, format!("不支持的归档条目类型: {}", other))),
        };
        header[156] = typeflag;
        if let Some(link) = &member.target {
            if link.len() > 100 {
                return Err(fail(code, category, format!("链接目标过长: {}", link)));
            }
            header[157..157 + link.len()].copy_from_slice(link.as_bytes());
        }
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        let checksum: u64 = header.iter().map(|byte| *byte as u64).sum();
        let checksum_text = format!("{:06o}\0 ", checksum);
        header[148..156].copy_from_slice(checksum_text.as_bytes());
        output
            .write_all(&header)
            .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
        if kind == "file" && !data.is_empty() {
            output
                .write_all(data)
                .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
            let remainder = data.len() % 512;
            if remainder != 0 {
                output
                    .write_all(&vec![0u8; 512 - remainder])
                    .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
            }
        }
    }
    output
        .write_all(&vec![0u8; 1024])
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    output
        .sync_all()
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    Ok(())
}

fn gzip_file(input: &Path, output: &Path, code: &str, category: &str) -> xpkg::Result<()> {
    let file = File::create(output)
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    let status = std::process::Command::new("gzip")
        .arg("-n")
        .arg("-c")
        .arg(input)
        .stdout(std::process::Stdio::from(file))
        .status()
        .map_err(|e| xpkg::XpkgError::io_categorized(code, category, &e, format!("无法执行 gzip: {}", e)))?;
    if !status.success() {
        return Err(fail(code, category, "gzip 压缩失败"));
    }
    Ok(())
}

fn gunzip_bytes(input: &Path, code: &str, category: &str) -> xpkg::Result<Vec<u8>> {
    let output = std::process::Command::new("gzip")
        .arg("-dc")
        .arg(input)
        .output()
        .map_err(|e| xpkg::XpkgError::io_categorized(code, category, &e, format!("无法执行 gzip: {}", e)))?;
    if !output.status.success() {
        return Err(fail(code, category, "gzip 解压失败"));
    }
    Ok(output.stdout)
}

fn write_ar(target: &Path, members: &[(&str, &[u8])], code: &str, category: &str) -> xpkg::Result<()> {
    let mut output = File::create(target)
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    output
        .write_all(b"!<arch>\n")
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    for (name, data) in members {
        let header = format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            name, 0, 0, 0, "100644", data.len()
        );
        if header.len() != 60 {
            return Err(fail(code, category, "ar 头长度非法"));
        }
        output
            .write_all(header.as_bytes())
            .and_then(|_| output.write_all(data))
            .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
        if data.len() % 2 == 1 {
            output
                .write_all(b"\n")
                .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
        }
    }
    output
        .sync_all()
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    Ok(())
}

fn read_ar(bytes: &[u8], code: &str, category: &str) -> xpkg::Result<BTreeMap<String, Vec<u8>>> {
    if !bytes.starts_with(b"!<arch>\n") {
        return Err(fail(code, category, "deb ar 头非法"));
    }
    let mut members = BTreeMap::new();
    let mut offset = 8usize;
    while offset + 60 <= bytes.len() {
        let header = &bytes[offset..offset + 60];
        if &header[58..60] != b"`\n" {
            return Err(fail(code, category, "deb ar 成员头非法"));
        }
        let name = String::from_utf8_lossy(&header[..16]).trim().to_string();
        let size_text = String::from_utf8_lossy(&header[48..58]).trim().to_string();
        let size: usize = size_text
            .parse()
            .map_err(|_| fail(code, category, format!("deb ar 成员大小非法: {:?}", size_text)))?;
        offset += 60;
        if offset + size > bytes.len() {
            return Err(fail(code, category, "deb ar 成员数据截断"));
        }
        members.insert(name, bytes[offset..offset + size].to_vec());
        offset += size;
        if size % 2 == 1 {
            offset += 1;
        }
    }
    Ok(members)
}

fn parse_tar_number(field: &[u8], code: &str, category: &str) -> xpkg::Result<u64> {
    if field[0] & 0x80 != 0 {
        let mut value: u64 = (field[0] & 0x7f) as u64;
        for byte in &field[1..] {
            value = value
                .checked_shl(8)
                .ok_or_else(|| fail(code, category, "tar 数值溢出"))?
                | *byte as u64;
        }
        return Ok(value);
    }
    let text: String = field
        .iter()
        .copied()
        .take_while(|byte| *byte != 0)
        .map(|byte| byte as char)
        .collect();
    let text = text.trim();
    if text.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(text, 8)
        .map_err(|_| fail(code, category, format!("tar 数值字段非法: {:?}", text)))
}

fn parse_tar(bytes: &[u8], layer: &str, code: &str, category: &str) -> xpkg::Result<Vec<DebArchiveEntry>> {
    let mut entries = Vec::new();
    let mut offset = 0usize;
    while offset + 512 <= bytes.len() {
        let header = &bytes[offset..offset + 512];
        if header.iter().all(|byte| *byte == 0) {
            break;
        }
        let name = String::from_utf8_lossy(
            &header[..100]
                .iter()
                .copied()
                .take_while(|byte| *byte != 0)
                .collect::<Vec<u8>>(),
        )
        .to_string();
        let prefix = String::from_utf8_lossy(
            &header[345..500]
                .iter()
                .copied()
                .take_while(|byte| *byte != 0)
                .collect::<Vec<u8>>(),
        )
        .to_string();
        let full_name = if prefix.is_empty() {
            name
        } else {
            format!("{}/{}", prefix, name)
        };
        let mode = (parse_tar_number(&header[100..108], code, category)? as u32) & 0o7777;
        let uid = u32::try_from(parse_tar_number(&header[108..116], code, category)?)
            .map_err(|_| fail(code, category, "tar uid 超出范围"))?;
        let gid = u32::try_from(parse_tar_number(&header[116..124], code, category)?)
            .map_err(|_| fail(code, category, "tar gid 超出范围"))?;
        let size = parse_tar_number(&header[124..136], code, category)?;
        let typeflag = header[156];
        let linkname = String::from_utf8_lossy(
            &header[157..257]
                .iter()
                .copied()
                .take_while(|byte| *byte != 0)
                .collect::<Vec<u8>>(),
        )
        .to_string();
        offset += 512;
        let data_end = offset
            .checked_add(size as usize)
            .ok_or_else(|| fail(code, category, "tar 成员大小溢出"))?;
        if data_end > bytes.len() {
            return Err(fail(code, category, "tar 成员数据截断"));
        }
        let data = &bytes[offset..data_end];
        offset = data_end + ((512 - (data_end % 512)) % 512);
        let path = normalize_archive_path(&full_name);
        if path.is_empty() || path == "." {
            continue;
        }
        let (kind, entry_size, sha256, target) = match typeflag {
            b'0' | 0 => ("file", size, Some(xpkg::sha256_bytes(data)), None),
            b'5' => ("directory", 0, None, None),
            b'2' => ("symlink", 0, None, Some(linkname)),
            b'1' => ("hardlink", 0, None, Some(linkname)),
            other => {
                return Err(fail(
                    code,
                    category,
                    format!("tar 包含不支持的成员类型 {:?}: {}", other as char, path),
                ))
            }
        };
        entries.push(DebArchiveEntry {
            layer: layer.to_string(),
            path,
            kind: kind.to_string(),
            mode,
            uid,
            gid,
            size: entry_size,
            sha256,
            target,
        });
    }
    sort_archive_entries(&mut entries);
    Ok(entries)
}

pub fn build_deb(
    spec: &DebBuildSpec,
    target: &Path,
    staging_dir: &Path,
    code: &str,
    category: &str,
) -> xpkg::Result<Vec<DebArchiveEntry>> {
    let control = render_control(spec, code, category)?;
    let conffiles = render_conffiles(&spec.conffiles, code, category)?;
    let control_members = {
        let mut members = vec![TarMember {
            path: ".".to_string(),
            kind: "directory".to_string(),
            mode: 0o755,
            uid: 0,
            gid: 0,
            target: None,
            data: None,
        }];
        members.push(TarMember {
            path: "./control".to_string(),
            kind: "file".to_string(),
            mode: 0o644,
            uid: 0,
            gid: 0,
            target: None,
            data: Some(control.into_bytes()),
        });
        if let Some(text) = conffiles {
            members.push(TarMember {
                path: "./conffiles".to_string(),
                kind: "file".to_string(),
                mode: 0o644,
                uid: 0,
                gid: 0,
                target: None,
                data: Some(text.into_bytes()),
            });
        }
        members
    };
    let mut data_members = vec![TarMember {
        path: ".".to_string(),
        kind: "directory".to_string(),
        mode: 0o755,
        uid: 0,
        gid: 0,
        target: None,
        data: None,
    }];
    let mut seen = std::collections::BTreeSet::new();
    let mut entries = spec.entries.clone();
    entries.sort_by(|left, right| (left.path.as_str(), left.kind.as_str()).cmp(&(right.path.as_str(), right.kind.as_str())));
    for entry in entries {
        if entry.uid > 4_294_967_294 || entry.gid > 4_294_967_294 {
            return Err(fail(code, category, format!("deb 条目 owner 超出范围: {}", entry.path)));
        }
        let path = validate_entry_path(&entry.path, code, category)?;
        if !seen.insert(path.clone()) {
            return Err(fail(code, category, format!("deb 条目重复: {}", path)));
        }
        let kind = match entry.kind.as_str() {
            "file" => "file",
            "dir" | "directory" => "directory",
            "link" | "symlink" => "symlink",
            other => return Err(fail(code, category, format!("deb 条目类型非法: {} {}", other, path))),
        };
        if kind == "file" && entry.data.is_none() {
            return Err(fail(code, category, format!("deb 文件条目缺少内容: {}", path)));
        }
        if kind == "symlink" && entry.target.is_none() {
            return Err(fail(code, category, format!("deb 链接条目缺少 target: {}", path)));
        }
        data_members.push(TarMember {
            path: format!("./{}", path),
            kind: kind.to_string(),
            mode: entry.mode,
            uid: entry.uid,
            gid: entry.gid,
            target: if kind == "symlink" { entry.target.clone() } else { None },
            data: if kind == "file" { entry.data } else { None },
        });
    }
    let expected = expected_entries(&data_members, &control_members);
    let stem = target
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_else(|| "artifact.deb".to_string());
    let control_raw = staging_dir.join(format!("{}.control.tar", stem));
    let data_raw = staging_dir.join(format!("{}.data.tar", stem));
    let control_gz = staging_dir.join(format!("{}.control.tar.gz", stem));
    let data_gz = staging_dir.join(format!("{}.data.tar.gz", stem));
    write_tar(&control_raw, &control_members, code, category)?;
    write_tar(&data_raw, &data_members, code, category)?;
    gzip_file(&control_raw, &control_gz, code, category)?;
    gzip_file(&data_raw, &data_gz, code, category)?;
    let control_data = std::fs::read(&control_gz)
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    let data_data = std::fs::read(&data_gz)
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    write_ar(
        target,
        &[
            ("debian-binary", b"2.0\n"),
            ("control.tar.gz", &control_data),
            ("data.tar.gz", &data_data),
        ],
        code,
        category,
    )?;
    for temp in [control_raw, data_raw, control_gz, data_gz] {
        let _ = std::fs::remove_file(temp);
    }
    let archive = std::fs::read(target)
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    let members = read_ar(&archive, code, category)?;
    let control_tar = members
        .get("control.tar.gz")
        .ok_or_else(|| fail(code, category, "deb 缺少 control.tar.gz"))?;
    let data_tar = members
        .get("data.tar.gz")
        .ok_or_else(|| fail(code, category, "deb 缺少 data.tar.gz"))?;
    let control_entries = parse_tar(&gunzip_bytes_from_bytes(control_tar, code, category)?, "control", code, category)?;
    let mut data_entries = parse_tar(&gunzip_bytes_from_bytes(data_tar, code, category)?, "data", code, category)?;
    data_entries.extend(control_entries);
    sort_archive_entries(&mut data_entries);
    if data_entries != expected {
        return Err(fail(
            "E_ARTIFACT_OWNER_INVALID",
            "artifact",
            format!("deb 归档读回与规范声明不一致: {}", target.display()),
        ));
    }
    Ok(data_entries)
}

fn gunzip_bytes_from_bytes(data: &[u8], code: &str, category: &str) -> xpkg::Result<Vec<u8>> {
    let temp = tempfile::NamedTempFile::new()
        .map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    std::fs::write(temp.path(), data).map_err(|e| xpkg::XpkgError::from_io_error(code, category, &e))?;
    gunzip_bytes(temp.path(), code, category)
}

pub fn join_prefix(prefix: &str, relative: &str) -> String {
    let prefix = prefix.trim_matches('/');
    let relative = relative.trim_matches('/');
    if prefix.is_empty() {
        relative.to_string()
    } else if relative.is_empty() {
        prefix.to_string()
    } else {
        format!("{}/{}", prefix, relative)
    }
}

pub fn conffile_path(prefix: &str, relative: &str) -> String {
    format!("/{}", join_prefix(prefix, relative))
}

pub fn render_range(range: &str, os_codename: &str) -> Vec<String> {
    let mut out = Vec::new();
    for token in range.split_whitespace() {
        let (op, ver) = if let Some(v) = token.strip_prefix(">=") {
            (">=", v)
        } else if let Some(v) = token.strip_prefix("<=") {
            ("<=", v)
        } else if let Some(v) = token.strip_prefix('<') {
            ("<<", v)
        } else if let Some(v) = token.strip_prefix('>') {
            (">>", v)
        } else if let Some(v) = token.strip_prefix('^') {
            ("^", v)
        } else if let Some(v) = token.strip_prefix('~') {
            ("~", v)
        } else {
            ("=", token)
        };
        match op {
            "^" | "~" => {
                if let Ok((major, minor, _)) = xpkg::parse_version(ver) {
                    out.push(format!("(>= {})", ver));
                    let upper = if op == "~" {
                        format!("{}.{}.0", major, minor + 1)
                    } else if major == 0 {
                        format!("0.{}.0", minor + 1)
                    } else {
                        format!("{}.0.0", major + 1)
                    };
                    out.push(format!("(<< {})", upper));
                }
            }
            "=" => out.push(format!("(= {}-0{})", ver, os_codename)),
            _ => out.push(format!("({} {})", op, ver)),
        }
    }
    out
}

pub fn render_depends(
    contract: &Contract,
    instance_id: &str,
    probe_names: &std::collections::BTreeSet<String>,
    os_codename: &str,
) -> xpkg::Result<String> {
    let package = contract
        .packages
        .iter()
        .find(|package| package.instance_id == instance_id)
        .ok_or_else(|| fail("E_DEB_FAILED", "deb", format!("契约缺少实例: {}", instance_id)))?;
    let mut parts = Vec::new();
    for dependency in package.dependencies.values() {
        let target = contract
            .packages
            .iter()
            .filter(|candidate| candidate.name == dependency.name)
            .min_by(|left, right| left.instance_id.cmp(&right.instance_id));
        let Some(target) = target else {
            continue;
        };
        let package_name = crate::deb::deb_name_for_instance(&target.instance_id);
        let constraints = render_range(&dependency.range, os_codename);
        if constraints.is_empty() {
            parts.push(package_name);
        } else {
            parts.extend(constraints.iter().map(|constraint| format!("{} {}", package_name, constraint)));
        }
    }
    for (name, range) in &package.prerequisites {
        if probe_names.contains(name) || range.contains('^') || range.contains('~') {
            continue;
        }
        let constraints = render_range(range, os_codename);
        if constraints.is_empty() {
            parts.push(name.clone());
        } else {
            parts.extend(constraints.iter().map(|constraint| format!("{} {}", name, constraint)));
        }
    }
    Ok(parts.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(path: &str, kind: &str) -> DebPayloadEntry {
        DebPayloadEntry {
            path: path.to_string(),
            kind: kind.to_string(),
            mode: if kind == "file" { 0o644 } else { 0o755 },
            uid: 1002,
            gid: 1003,
            target: if kind == "link" {
                Some("target".to_string())
            } else {
                None
            },
            data: if kind == "file" {
                Some(b"payload\n".to_vec())
            } else {
                None
            },
        }
    }

    fn declared_map(items: &[(&str, u32, u32, u32)]) -> BTreeMap<String, (u32, u32, u32)> {
        items
            .iter()
            .map(|(path, mode, uid, gid)| ((*path).to_string(), (*mode, *uid, *gid)))
            .collect()
    }

    fn attrs(entries: &[DebPayloadEntry], path: &str) -> Option<(u32, u32, u32)> {
        entries
            .iter()
            .find(|item| item.path == path)
            .map(|item| (item.mode, item.uid, item.gid))
    }

    fn spec(entries: Vec<DebPayloadEntry>) -> DebBuildSpec {
        DebBuildSpec {
            package: "xpn-shared-000000000000".to_string(),
            version: "0.1.0-0noble".to_string(),
            architecture: "amd64".to_string(),
            maintainer: "t <t@example.com>".to_string(),
            description: "test".to_string(),
            section: "misc".to_string(),
            priority: "optional".to_string(),
            depends: None,
            conffiles: vec![],
            instance_id: "package:test#default".to_string(),
            logical_prefix: "/opt/xpn-deb".to_string(),
            pkg_type: "resource".to_string(),
            scope: None,
            codename: "dev".to_string(),
            deployment_id: "test-deploy".to_string(),
            entries,
        }
    }

    #[test]
    fn complete_entries_adds_prefix_and_system_ancestors() {
        let entries = vec![entry("opt/xpn-deb/share/a.txt", "file")];
        let declared = declared_map(&[
            ("opt/xpn-deb", 0o750, 1002, 1003),
            ("opt/xpn-deb/share", 0o755, 1002, 1003),
        ]);
        let result =
            complete_deb_entries(entries, "/opt/xpn-deb", &declared, "E_DEB_FAILED", "deb")
                .unwrap();
        assert_eq!(attrs(&result, "opt"), Some((0o755, 0, 0)));
        assert_eq!(attrs(&result, "opt/xpn-deb"), Some((0o750, 1002, 1003)));
        assert_eq!(
            attrs(&result, "opt/xpn-deb/share"),
            Some((0o755, 1002, 1003))
        );
        assert_eq!(result.len(), 4);
        assert_eq!(result.iter().filter(|item| item.path == "opt").count(), 1);
    }

    #[test]
    fn complete_entries_handles_shared_ancestors_nested_dirs_empty_dirs_links_and_conffiles() {
        let mut empty_dir = entry("opt/xpn-deb/share/empty", "dir");
        empty_dir.mode = 0o700;
        empty_dir.uid = 0;
        empty_dir.gid = 0;
        let entries = vec![
            entry("opt/xpn-deb/share/deep/a.txt", "file"),
            entry("opt/xpn-deb/share/b.txt", "file"),
            entry("opt/xpn-deb/bin/link", "link"),
            empty_dir,
            entry("opt/xpn-deb/etc/app.conf", "file"),
        ];
        let declared = declared_map(&[
            ("opt/xpn-deb", 0o755, 0, 0),
            ("opt/xpn-deb/share", 0o755, 0, 0),
            ("opt/xpn-deb/share/deep", 0o755, 0, 0),
            ("opt/xpn-deb/bin", 0o755, 0, 0),
            ("opt/xpn-deb/share/empty", 0o700, 0, 0),
            ("opt/xpn-deb/etc", 0o755, 0, 0),
        ]);
        let result =
            complete_deb_entries(entries, "/opt/xpn-deb", &declared, "E_DEB_FAILED", "deb")
                .unwrap();
        let paths: std::collections::BTreeSet<&str> =
            result.iter().map(|item| item.path.as_str()).collect();
        for expected in [
            "opt",
            "opt/xpn-deb",
            "opt/xpn-deb/share",
            "opt/xpn-deb/share/deep",
            "opt/xpn-deb/bin",
            "opt/xpn-deb/share/empty",
            "opt/xpn-deb/etc",
        ] {
            assert!(paths.contains(expected), "missing {expected}");
        }
        assert_eq!(
            attrs(&result, "opt/xpn-deb/share/empty"),
            Some((0o700, 0, 0))
        );
        assert!(result.iter().any(|item| item.path == "opt/xpn-deb/bin/link"
            && item.kind == "link"
            && item.target.as_deref() == Some("target")));
        assert!(result
            .iter()
            .any(|item| item.path == "opt/xpn-deb/etc/app.conf" && item.kind == "file"));
        assert_eq!(result.len(), paths.len(), "no duplicate paths");
    }

    #[test]
    fn complete_entries_preserves_existing_directories_and_rejects_attribute_conflict() {
        let mut existing = entry("opt/xpn-deb/share", "dir");
        existing.mode = 0o755;
        let entries = vec![existing, entry("opt/xpn-deb/share/a.txt", "file")];
        let declared = declared_map(&[
            ("opt/xpn-deb", 0o755, 0, 0),
            ("opt/xpn-deb/share", 0o755, 1002, 1003),
        ]);
        let result =
            complete_deb_entries(entries, "/opt/xpn-deb", &declared, "E_DEB_FAILED", "deb")
                .unwrap();
        assert_eq!(
            attrs(&result, "opt/xpn-deb/share"),
            Some((0o755, 1002, 1003))
        );

        let mut mismatched = entry("opt/xpn-deb/share", "dir");
        mismatched.mode = 0o700;
        let error = complete_deb_entries(
            vec![mismatched],
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap_err();
        assert!(
            error.message.contains("deb 目录属性冲突"),
            "{}",
            error.message
        );
    }

    #[test]
    fn complete_entries_rejects_file_directory_conflict_and_duplicates() {
        let declared = declared_map(&[
            ("opt/xpn-deb", 0o755, 0, 0),
            ("opt/xpn-deb/share", 0o755, 0, 0),
        ]);
        let conflict = complete_deb_entries(
            vec![
                entry("opt/xpn-deb/share", "file"),
                entry("opt/xpn-deb/share/a.txt", "file"),
            ],
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap_err();
        assert!(
            conflict.message.contains("deb 路径冲突"),
            "{}",
            conflict.message
        );

        let duplicate = complete_deb_entries(
            vec![
                entry("opt/xpn-deb/share/a.txt", "file"),
                entry("opt/xpn-deb/share/a.txt", "file"),
            ],
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap_err();
        assert!(
            duplicate.message.contains("deb 条目重复"),
            "{}",
            duplicate.message
        );
    }

    #[test]
    fn complete_entries_rejects_missing_declared_parent_and_illegal_paths() {
        let declared = declared_map(&[("opt/xpn-deb", 0o755, 0, 0)]);
        let missing = complete_deb_entries(
            vec![entry("opt/xpn-deb/share/a.txt", "file")],
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap_err();
        assert!(
            missing
                .message
                .contains("Contract directories 缺少父目录属性"),
            "{}",
            missing.message
        );

        for path in ["../evil", "opt/xpn-deb/../evil", "opt//xpn-deb/a"] {
            let error = complete_deb_entries(
                vec![entry(path, "file")],
                "/opt/xpn-deb",
                &declared,
                "E_DEB_FAILED",
                "deb",
            )
            .unwrap_err();
            assert!(
                error.message.contains("deb 条目路径非法"),
                "{path}: {}",
                error.message
            );
        }

        let bad_kind = complete_deb_entries(
            vec![entry("opt/xpn-deb/a", "fifo")],
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap_err();
        assert!(
            bad_kind.message.contains("deb 条目类型非法"),
            "{}",
            bad_kind.message
        );
    }

    #[test]
    fn complete_entries_normalizes_paths_and_is_idempotent_under_input_reordering() {
        let declared = declared_map(&[
            ("opt/xpn-deb", 0o755, 0, 0),
            ("opt/xpn-deb/share", 0o755, 0, 0),
        ]);
        let forward = vec![
            entry("./opt/xpn-deb/share/a.txt/", "file"),
            entry("opt/xpn-deb/share/b.txt", "file"),
        ];
        let mut backward = forward.clone();
        backward.reverse();
        let first = complete_deb_entries(
            forward.clone(),
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap();
        let second =
            complete_deb_entries(backward, "/opt/xpn-deb", &declared, "E_DEB_FAILED", "deb")
                .unwrap();
        let third = complete_deb_entries(
            first.clone(),
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap();
        let signature = |items: &[DebPayloadEntry]| -> Vec<(String, String, u32, u32, u32)> {
            items
                .iter()
                .map(|item| {
                    (
                        item.path.clone(),
                        item.kind.clone(),
                        item.mode,
                        item.uid,
                        item.gid,
                    )
                })
                .collect()
        };
        assert!(first
            .iter()
            .any(|item| item.path == "opt/xpn-deb/share/a.txt"));
        assert_eq!(signature(&first), signature(&second));
        assert_eq!(signature(&first), signature(&third));
    }

    #[test]
    fn complete_entries_handles_non_default_and_root_prefixes() {
        let declared = declared_map(&[
            ("kepler/sdk", 0o750, 1002, 1003),
            ("kepler/sdk/lib", 0o755, 1002, 1003),
        ]);
        let result = complete_deb_entries(
            vec![entry("kepler/sdk/lib/a.so", "file")],
            "/kepler/sdk",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap();
        assert_eq!(attrs(&result, "kepler"), Some((0o755, 0, 0)));
        assert_eq!(attrs(&result, "kepler/sdk"), Some((0o750, 1002, 1003)));

        let root_declared = declared_map(&[("share", 0o750, 1002, 1003)]);
        let root_result = complete_deb_entries(
            vec![entry("share/a.txt", "file")],
            "/",
            &root_declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap();
        assert_eq!(attrs(&root_result, "share"), Some((0o750, 1002, 1003)));
        assert!(root_result.iter().all(|item| item.path != "opt"));
        assert_eq!(root_result.len(), 2);
    }

    #[test]
    fn complete_entries_adds_prefix_directory_for_empty_payload() {
        let declared = declared_map(&[("opt/xpn-deb", 0o750, 1002, 1003)]);
        let result =
            complete_deb_entries(vec![], "/opt/xpn-deb", &declared, "E_DEB_FAILED", "deb").unwrap();
        assert_eq!(result.len(), 2);
        assert_eq!(attrs(&result, "opt"), Some((0o755, 0, 0)));
        assert_eq!(attrs(&result, "opt/xpn-deb"), Some((0o750, 1002, 1003)));

        let root_empty =
            complete_deb_entries(vec![], "/", &BTreeMap::new(), "E_DEB_FAILED", "deb").unwrap();
        assert!(root_empty.is_empty());
    }

    #[test]
    fn build_deb_archive_contains_complete_ancestor_directories_and_is_deterministic() {
        let declared = declared_map(&[
            ("opt/xpn-deb", 0o755, 0, 0),
            ("opt/xpn-deb/share", 0o755, 0, 0),
        ]);
        let mut complete = complete_deb_entries(
            vec![
                entry("opt/xpn-deb/share/a.txt", "file"),
                entry("opt/xpn-deb/share/link", "link"),
            ],
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap();
        complete.sort_by(|left, right| left.path.cmp(&right.path));

        let temp = tempfile::tempdir().unwrap();
        let first_target = temp.path().join("first.deb");
        let second_target = temp.path().join("second.deb");
        let first_entries = build_deb(
            &spec(complete.clone()),
            &first_target,
            temp.path(),
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap();
        let mut reversed = complete;
        reversed.reverse();
        let second_entries = build_deb(
            &spec(reversed),
            &second_target,
            temp.path(),
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap();
        assert_eq!(first_entries, second_entries);
        let data_paths: std::collections::BTreeSet<&str> = first_entries
            .iter()
            .filter(|item| item.layer == "data")
            .map(|item| item.path.as_str())
            .collect();
        for expected in [
            "opt",
            "opt/xpn-deb",
            "opt/xpn-deb/share",
            "opt/xpn-deb/share/a.txt",
            "opt/xpn-deb/share/link",
        ] {
            assert!(data_paths.contains(expected), "missing {expected}");
        }
        assert_eq!(
            first_entries
                .iter()
                .find(|item| item.path == "opt")
                .map(|item| (item.kind.as_str(), item.mode, item.uid, item.gid)),
            Some(("directory", 0o755, 0, 0))
        );
        assert_eq!(
            std::fs::read(&first_target).unwrap(),
            std::fs::read(&second_target).unwrap()
        );
    }

    #[test]
    fn build_deb_rejects_archive_write_failure() {
        let declared = declared_map(&[
            ("opt/xpn-deb", 0o755, 0, 0),
            ("opt/xpn-deb/share", 0o755, 0, 0),
        ]);
        let complete = complete_deb_entries(
            vec![entry("opt/xpn-deb/share/a.txt", "file")],
            "/opt/xpn-deb",
            &declared,
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap();
        let temp = tempfile::tempdir().unwrap();
        let missing_dir = temp.path().join("missing");
        let error = build_deb(
            &spec(complete),
            &missing_dir.join("out.deb"),
            temp.path(),
            "E_DEB_FAILED",
            "deb",
        )
        .unwrap_err();
        assert!(!error.message.is_empty());
    }
}
