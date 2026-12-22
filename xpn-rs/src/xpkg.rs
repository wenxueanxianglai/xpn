use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Seek, Write};
use std::path::Path;

pub const SPEC_VERSION: &str = "xpn/4";
pub const SPEC_COMPAT: &[&str] = &["xpn/4"];

/// 只接受 xpn/4；写入侧统一使用 SPEC_VERSION。
pub fn spec_supported(value: &str) -> bool {
    SPEC_COMPAT.contains(&value)
}

/// 容器协议标识（ZIP comment）。写入侧只写这里，读取侧只认这里。
pub const CONTAINER_ZXP: &str = "zxp/4";
pub const CONTAINER_XPSE: &str = "xpse/4";

/// 4.0.0 只定义这两种容器；`/2`、`/3` 与未知 comment 一律拒绝。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Container {
    Zxp,
    Xpse,
}

impl Container {
    pub fn expected(self) -> &'static str {
        match self {
            Container::Zxp => CONTAINER_ZXP,
            Container::Xpse => CONTAINER_XPSE,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Container::Zxp => "zxp",
            Container::Xpse => "xpse",
        }
    }
}

/// 唯一的容器版本判定入口：只接受对应容器的 v4 comment。
/// 缺失、`/2`、`/3`、其他容器或未知版本都显式拒绝，不做降级解析。
pub fn check_container_comment(comment: &[u8], container: Container, path: &Path) -> Result<()> {
    if comment == container.expected().as_bytes() {
        return Ok(());
    }
    let found = if comment.is_empty() {
        "<缺失>".to_string()
    } else {
        String::from_utf8_lossy(comment).into_owned()
    };
    let hint = match container {
        Container::Xpse if comment == CONTAINER_ZXP.as_bytes() => {
            "；这是 zxp 包，不是 .xpse 介质，请先 index/resolve/bundle"
        }
        Container::Zxp if comment == CONTAINER_XPSE.as_bytes() => "；这是 .xpse 介质，不是 zxp 包",
        _ => "",
    };
    Err(unsupported(format!(
        "{} 容器 comment 版本不支持(期望 {}，发现 {}){}: {}；请使用 4.0.0 重新构建/打包",
        container.name(),
        container.expected(),
        found,
        hint,
        path.display()
    )))
}
pub const MAX_ARCHIVE_MEMBERS: usize = 100_000;
pub const MAX_ARCHIVE_MEMBER_SIZE: u64 = 2 * 1024 * 1024 * 1024;
pub const MAX_ARCHIVE_TOTAL_SIZE: u64 = 16 * 1024 * 1024 * 1024;
pub const MAX_METADATA_SIZE: u64 = 16 * 1024 * 1024;

/// 归档权限位不得携带 setuid/setgid/sticky，避免 root 安装产生提权文件。
pub fn sanitized_mode(mode: u32) -> u32 {
    mode & 0o777
}

pub fn add_archive_bytes(total: &mut u64, size: u64) -> Result<()> {
    *total = total
        .checked_add(size)
        .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "归档实际总解压大小溢出".to_string()))?;
    if *total > MAX_ARCHIVE_TOTAL_SIZE {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "归档实际总解压大小超过 16 GiB".to_string());
    }
    Ok(())
}

/// E-DEC-01：内部类型化错误（不依赖字符串哨兵）；CLI 边界直接输出
/// error.v4 的 code/category/field/detail/retryable。
#[derive(Debug, Clone)]
pub struct XpkgError {
    pub code: String,
    pub category: String,
    pub field: Option<String>,
    pub detail: Option<String>,
    pub retryable: bool,
    pub message: String,
    coded: bool,
    trust_gate: bool,
    preflight: bool,
    fail_closed: bool,
}

impl XpkgError {
    pub fn fail_closed(mut self) -> Self {
        self.fail_closed = true;
        self
    }

    /// OS I/O 错误按 ErrorKind/errno 显式映射权限/只读失败，不依赖消息文本；
    /// 非 I/O 错误（serde/zip/walkdir/XpkgError 等）保持模块分类码。
    pub fn from_io_error(
        code: &str,
        category: &str,
        error: &(dyn std::error::Error + 'static),
    ) -> Self {
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(io.raw_os_error(), Some(13) | Some(30))
            {
                return coded_err("E_PERMISSION_DENIED", "permission", None, io.to_string());
            }
        }
        Self::new_categorized(code, category, error.to_string())
    }

    pub fn io_categorized(
        code: &str,
        category: &str,
        error: &(dyn std::error::Error + 'static),
        message: impl Into<String>,
    ) -> Self {
        if let Some(io) = error.downcast_ref::<std::io::Error>() {
            if io.kind() == std::io::ErrorKind::PermissionDenied
                || matches!(io.raw_os_error(), Some(13) | Some(30))
            {
                return coded_err("E_PERMISSION_DENIED", "permission", None, message.into());
            }
        }
        Self::new_categorized(code, category, message)
    }

    /// 模块级业务失败（E-DEC-01）：携带稳定 code/category，不使用字符串哨兵；
    /// 默认非 fail-closed，供 T-DEC-03 按事务执行失败重试语义处理。
    pub fn new_categorized(code: &str, category: &str, message: impl Into<String>) -> Self {
        let message = message.into();
        if let Some(spec) = crate::error_catalog::lookup(code) {
            if spec.category == category {
                return Self {
                    code: code.to_string(),
                    category: category.to_string(),
                    field: None,
                    detail: None,
                    retryable: spec.retryable,
                    message,
                    coded: false,
                    trust_gate: false,
                    preflight: false,
                    fail_closed: false,
                };
            }
        }
        debug_assert!(false, "error code/category not in catalog: {}/{}", code, category);
        XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", format!("未登记错误码契约: {} ({})", code, category)).fail_closed()
    }

    pub fn trust_gate(message: impl Into<String>) -> Self {
        Self {
            code: "E_TRUST_GATE".to_string(),
            category: "trust".to_string(),
            field: None,
            detail: None,
            retryable: false,
            message: message.into(),
            coded: false,
            trust_gate: true,
            preflight: false,
            fail_closed: true,
        }
    }

    /// 包装已类型化错误进入 TrustGate：保留其公开 code/category/field。
    pub fn trust_gate_error(error: XpkgError) -> Self {
        if error.is_coded() || error.is_fail_closed() {
            Self {
                coded: error.coded,
                trust_gate: true,
                preflight: false,
                fail_closed: true,
                ..error
            }
        } else {
            Self {
                message: error.message,
                ..Self::trust_gate("")
            }
        }
    }

    pub fn is_trust_gate(&self) -> bool {
        self.trust_gate
    }

    /// 预检失败（目标/依赖/环境不兼容）属于计划验证，不是执行失败：
    /// 不得写 operation/history，也不得创建状态目录。
    pub fn preflight(message: impl Into<String>) -> Self {
        Self {
            code: "E_PREFLIGHT".to_string(),
            category: "preflight".to_string(),
            field: None,
            detail: None,
            retryable: false,
            message: message.into(),
            coded: false,
            trust_gate: false,
            preflight: true,
            fail_closed: true,
        }
    }

    pub fn preflight_error(error: XpkgError) -> Self {
        if error.is_coded() || error.is_fail_closed() {
            Self {
                coded: error.coded,
                trust_gate: false,
                preflight: true,
                fail_closed: true,
                ..error
            }
        } else {
            Self {
                message: error.message,
                ..Self::preflight("")
            }
        }
    }

    pub fn is_preflight(&self) -> bool {
        self.preflight
    }

    pub fn is_coded(&self) -> bool {
        self.coded
    }

    /// T-DEC-03：未知/不一致/未记账外部占用/材料损坏/前置边界等 fail-closed 错误不得重试。
    pub fn is_fail_closed(&self) -> bool {
        self.coded || self.trust_gate || self.preflight || self.fail_closed
    }

    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }
}

pub fn unsupported(message: impl Into<String>) -> XpkgError {
    coded_err(
        "E_VERSION_UNSUPPORTED",
        "invalid_document",
        None,
        message.into(),
    )
}

pub fn coded_err(
    code: &str,
    category: &str,
    field: Option<&str>,
    message: impl Into<String>,
) -> XpkgError {
    if let Some(spec) = crate::error_catalog::lookup(code) {
        debug_assert_eq!(spec.category, category, "error category mismatch: {}", code);
        debug_assert_eq!(
            spec.retryable,
            code == "E_LOCK_BUSY",
            "error retryable mismatch: {}",
            code
        );
        if spec.category != category || spec.retryable != (code == "E_LOCK_BUSY") {
            return XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", format!("未登记错误码契约: {} ({}/{})", code, category, spec.category)).fail_closed();
        }
    } else {
        debug_assert!(false, "error code not in catalog: {}", code);
        return XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", format!("未登记错误码: {}", code)).fail_closed();
    }
    XpkgError {
        code: code.to_string(),
        category: category.to_string(),
        field: field.map(str::to_string),
        detail: None,
        retryable: code == "E_LOCK_BUSY",
        message: message.into(),
        coded: true,
        trust_gate: false,
        preflight: false,
        fail_closed: true,
    }
}



impl std::fmt::Display for XpkgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for XpkgError {}
impl From<String> for XpkgError {
    fn from(message: String) -> Self {
        XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", message)
    }
}
pub type Result<T> = std::result::Result<T, XpkgError>;
pub fn err_categorized<T>(
    code: &str,
    category: &str,
    msg: impl Into<String>,
) -> Result<T> {
    Err(XpkgError::new_categorized(code, category, msg))
}

pub fn err_categorized_fail_closed<T>(
    code: &str,
    category: &str,
    msg: impl Into<String>,
) -> Result<T> {
    Err(XpkgError::new_categorized(code, category, msg).fail_closed())
}

pub fn validate_relative_path(rel: &str) -> Result<()> {
    use std::path::Component;
    if rel.is_empty()
        || rel.contains('\\')
        || rel
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        || !Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("非法相对路径: {:?}", rel));
    }
    Ok(())
}

/// 删除文件后清理包前缀内变空的父目录。
/// 自定义 install_root 下会清理到安装根（但不删除安装根本身）；
/// 系统根 `/` 下只清理逻辑前缀内的目录，避免触碰系统共享目录。
/// 删除非根前缀下的空 `.xpn/hooks` 和 `.xpn` 目录。
/// 前缀为 `/` 时 `.xpn` 是安装状态库，绝不能删除。
pub(crate) fn prune_empty_prefix_metadata(root: &Path, prefix: &str) -> Result<()> {
    let base = root.join(prefix.trim_start_matches('/'));
    if base == root {
        return Ok(());
    }
    let metadata = base.join(".xpn");
    crate::atomic_fs::remove_dir_if_empty_synced(&metadata.join("hooks"))?;
    crate::atomic_fs::remove_dir_if_empty_synced(&metadata)?;
    Ok(())
}
/// 归档目录条目最多允许一个尾斜杠；校验与解包必须使用同一结果。
fn validated_archive_member(name: &str) -> Result<&str> {
    let relative = name.strip_suffix('/').unwrap_or(name);
    validate_relative_path(relative)?;
    Ok(relative)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ArchiveMemberKind {
    File,
    Directory,
}

/// 归档成员按规范化目标路径建立文件/目录命名空间，拒绝别名和父子冲突。
fn validate_archive_target(
    targets: &BTreeMap<String, ArchiveMemberKind>,
    relative: &str,
    kind: ArchiveMemberKind,
) -> Result<()> {
    if targets.contains_key(relative) {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("归档包含重复成员: {}", relative));
    }
    for (index, _) in relative.match_indices('/') {
        let ancestor = &relative[..index];
        if targets.get(ancestor) == Some(&ArchiveMemberKind::File) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!(
                "归档成员路径冲突: {} 是文件或链接，不能包含子成员 {}",
                ancestor, relative
            ));
        }
    }
    if kind == ArchiveMemberKind::File {
        let prefix = format!("{}/", relative);
        if let Some((child, _)) = targets.range(prefix.clone()..).next() {
            if child.starts_with(&prefix) {
                return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!(
                    "归档成员路径冲突: {} 是文件或链接，不能包含子成员 {}",
                    relative, child
                ));
            }
        }
    }
    Ok(())
}
pub fn validate_zip_archive<R: std::io::Read + std::io::Seek>(
    archive: &mut zip::ZipArchive<R>,
    path: &Path,
) -> Result<()> {
    let central_start = archive.central_directory_start();
    let mut reader = std::fs::File::open(path).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    reader
        .seek(std::io::SeekFrom::Start(central_start))
        .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    let mut data = Vec::new();
    reader
        .read_to_end(&mut data)
        .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    let eocd = data
        .windows(4)
        .rposition(|bytes| bytes == [0x50, 0x4b, 0x05, 0x06])
        .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "归档缺少中央目录结束记录".to_string()))?;
    if eocd + 22 > data.len() {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "中央目录结束记录不完整".to_string());
    }
    let central_size = u32::from_le_bytes(data[eocd + 12..eocd + 16].try_into().unwrap()) as usize;
    if central_size > eocd {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "中央目录大小非法".to_string());
    }
    let central_end = eocd;
    let mut names = BTreeSet::new();
    let mut targets: BTreeMap<String, ArchiveMemberKind> = BTreeMap::new();
    let mut cursor = 0;
    while cursor < central_end {
        if cursor + 46 > central_end || data[cursor..cursor + 4] != [0x50, 0x4b, 0x01, 0x02] {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "中央目录成员记录非法".to_string());
        }
        let name_len =
            u16::from_le_bytes(data[cursor + 28..cursor + 30].try_into().unwrap()) as usize;
        let extra_len =
            u16::from_le_bytes(data[cursor + 30..cursor + 32].try_into().unwrap()) as usize;
        let comment_len =
            u16::from_le_bytes(data[cursor + 32..cursor + 34].try_into().unwrap()) as usize;
        let name_start = cursor + 46;
        let next = name_start + name_len + extra_len + comment_len;
        if next > central_end {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "中央目录成员记录越界".to_string());
        }
        let name = std::str::from_utf8(&data[name_start..name_start + name_len])
            .map_err(|_| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "归档成员名不是合法 UTF-8".to_string()))?;
        let relative = validated_archive_member(name)?;
        let kind = if name.ends_with('/') {
            ArchiveMemberKind::Directory
        } else {
            ArchiveMemberKind::File
        };
        if !names.insert(name.to_string()) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("归档包含重复成员: {}", name));
        }
        validate_archive_target(&targets, relative, kind)?;
        targets.insert(relative.to_string(), kind);
        cursor = next;
    }
    if archive.len() > MAX_ARCHIVE_MEMBERS {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!(
            "归档成员数超过限制 {}: {}",
            MAX_ARCHIVE_MEMBERS,
            path.display()
        ));
    }
    let mut total = 0u64;
    for index in 0..archive.len() {
        let member = archive
            .by_index(index)
            .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        if member.size() > MAX_ARCHIVE_MEMBER_SIZE {
            let name = member
                .name()
                .map(|name| name.to_string())
                .unwrap_or_else(|_| "<非法成员名>".to_string());
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("归档成员声明大小超过 2 GiB: {}", name));
        }
        total = total
            .checked_add(member.size())
            .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "归档声明总大小溢出".to_string()))?;
        if total > MAX_ARCHIVE_TOTAL_SIZE {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("归档声明总解压大小超过 16 GiB: {}", path.display()));
        }
    }
    Ok(())
}

pub fn read_member_limited<R: Read>(reader: &mut R, limit: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader
        .by_ref()
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    if data.len() as u64 > limit {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "归档成员实际读取大小超过限制".to_string());
    }
    Ok(data)
}

pub struct StreamInspection {
    pub size: u64,
    pub sha256: String,
    pub is_text: bool,
}

pub fn inspect_stream<R: Read>(
    reader: &mut R,
    limit: u64,
    total: &mut u64,
    reject_nul: bool,
) -> Result<StreamInspection> {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut pending = Vec::new();
    let mut size = 0u64;
    let mut is_text = true;
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        if count == 0 {
            break;
        }
        size = size
            .checked_add(count as u64)
            .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "流式读取大小溢出".to_string()))?;
        if size > limit {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "归档成员实际读取大小超过限制".to_string());
        }
        add_archive_bytes(total, count as u64)?;
        hash.update(&buffer[..count]);
        if reject_nul && buffer[..count].contains(&0) {
            is_text = false;
        }
        if is_text {
            let mut chunk = Vec::with_capacity(pending.len() + count);
            chunk.extend_from_slice(&pending);
            chunk.extend_from_slice(&buffer[..count]);
            match std::str::from_utf8(&chunk) {
                Ok(_) => pending.clear(),
                Err(error) if error.error_len().is_some() => {
                    is_text = false;
                    pending.clear();
                }
                Err(error) => pending = chunk[error.valid_up_to()..].to_vec(),
            }
        }
    }
    if !pending.is_empty() {
        is_text = false;
    }
    Ok(StreamInspection {
        size,
        sha256: format!("{:x}", hash.finalize()),
        is_text,
    })
}

pub struct ReplacementResult {
    pub sha256: String,
    pub replacements: usize,
    pub written: u64,
}

/// 流式复制并计算摘要，内存占用与成员大小无关。
pub fn copy_stream_limited<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    limit: u64,
) -> Result<(u64, String)> {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    let mut buffer = [0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        if count == 0 {
            break;
        }
        total = total
            .checked_add(count as u64)
            .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "流式复制大小溢出".to_string()))?;
        if total > limit {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "归档成员实际读取大小超过限制".to_string());
        }
        hash.update(&buffer[..count]);
        writer
            .write_all(&buffer[..count])
            .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    }
    Ok((total, format!("{:x}", hash.finalize())))
}

pub fn replace_stream<R: Read, W: Write>(
    reader: &mut R,
    writer: &mut W,
    replacements: &[(&[u8], &[u8])],
) -> Result<ReplacementResult> {
    use sha2::Digest;
    if replacements.iter().any(|(from, _)| from.is_empty()) {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "流式替换不允许空匹配串".to_string());
    }
    let max_pattern = replacements
        .iter()
        .map(|(from, _)| from.len())
        .max()
        .unwrap_or(0);
    let keep = max_pattern.saturating_sub(1);
    let mut hash = sha2::Sha256::new();
    let mut buffer = [0u8; 64 * 1024];
    let mut data: Vec<u8> = Vec::new();
    let mut hits = 0usize;
    let mut written_total = 0u64;
    loop {
        let count = reader
            .read(&mut buffer)
            .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        data.extend_from_slice(&buffer[..count]);
        let eof = count == 0;
        // 每个缓冲区只对每个模式扫描一次，避免每个命中后从头重扫全部内容。
        let mut matches: Vec<(usize, usize)> = Vec::new();
        for (replacement_index, (from, _)) in replacements.iter().enumerate() {
            if from.len() > data.len() {
                continue;
            }
            let last_start = data.len() - from.len();
            let mut offset = 0usize;
            while offset <= last_start {
                if data[offset..].starts_with(from) {
                    matches.push((offset, replacement_index));
                    offset += 1;
                } else {
                    offset += 1;
                }
            }
        }
        matches.sort_unstable();
        let mut cursor = 0usize;
        for (position, replacement_index) in matches {
            let (from, to) = replacements[replacement_index];
            if position < cursor || position + from.len() > data.len() {
                continue;
            }
            let prefix = &data[cursor..position];
            writer
                .write_all(prefix)
                .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            hash.update(prefix);
            writer
                .write_all(to)
                .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            hash.update(to);
            written_total += prefix.len() as u64 + to.len() as u64;
            cursor = position + from.len();
            hits += 1;
        }
        if eof {
            let tail = &data[cursor..];
            writer
                .write_all(tail)
                .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            hash.update(tail);
            written_total += tail.len() as u64;
            break;
        }
        let remaining = data.len() - cursor;
        let emit_end = if remaining > keep {
            data.len() - keep
        } else {
            cursor
        };
        let tail = &data[cursor..emit_end];
        writer
            .write_all(tail)
            .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        hash.update(tail);
        written_total += tail.len() as u64;
        data.drain(..emit_end.max(cursor));
    }
    Ok(ReplacementResult {
        sha256: format!("{:x}", hash.finalize()),
        replacements: hits,
        written: written_total,
    })
}

pub fn replace_stream_to_path<R: Read>(
    reader: &mut R,
    target: &Path,
    replacements: &[(&[u8], &[u8])],
) -> Result<ReplacementResult> {
    if let Some(parent) = target.parent() {
        crate::atomic_fs::create_dir_all_synced(parent)?;
    }
    if replacements.len() <= 1 {
        let mut output = std::fs::File::create(target).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        let outcome = replace_stream(reader, &mut output, replacements)?;
        output
            .sync_all()
            .map_err(|e| XpkgError::io_categorized("E_XPKG_INVALID", "invalid_document", &e, format!("替换输出文件 fsync 失败: {}", e)))?;
        return Ok(outcome);
    }
    let work =
        tempfile::tempdir_in(target.parent().unwrap()).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    let mut current = work.path().join("replacement-0");
    let mut hits = 0;
    let mut digest = String::new();
    let mut last_written = 0u64;
    for (index, replacement) in replacements.iter().enumerate() {
        let next = if index + 1 == replacements.len() {
            target.to_path_buf()
        } else {
            work.path().join(format!("replacement-{}", index + 1))
        };
        let outcome = if index == 0 {
            let mut output = std::fs::File::create(&next).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            let outcome = replace_stream(reader, &mut output, &[*replacement])?;
            if index + 1 == replacements.len() {
                output
                    .sync_all()
                    .map_err(|e| XpkgError::io_categorized("E_XPKG_INVALID", "invalid_document", &e, format!("替换输出文件 fsync 失败: {}", e)))?;
            }
            outcome
        } else {
            let mut input = std::fs::File::open(&current).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            let mut output = std::fs::File::create(&next).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            let outcome = replace_stream(&mut input, &mut output, &[*replacement])?;
            if index + 1 == replacements.len() {
                output
                    .sync_all()
                    .map_err(|e| XpkgError::io_categorized("E_XPKG_INVALID", "invalid_document", &e, format!("替换输出文件 fsync 失败: {}", e)))?;
            }
            outcome
        };
        hits += outcome.replacements;
        digest = outcome.sha256;
        last_written = outcome.written;
        current = next;
    }
    Ok(ReplacementResult {
        sha256: digest,
        replacements: hits,
        written: last_written,
    })
}

pub fn extract_zip_archive<R: Read + Seek>(
    archive: &mut zip::ZipArchive<R>,
    archive_path: &Path,
    out_dir: &Path,
) -> Result<usize> {
    validate_zip_archive(archive, archive_path)?;
    std::fs::create_dir_all(out_dir).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    let mut total = 0u64;
    let mut count = 0;
    for index in 0..archive.len() {
        let mut member = archive
            .by_index(index)
            .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        let name = member
            .name()
            .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?
            .to_string();
        let relative = validated_archive_member(&name)?;
        let target = out_dir.join(relative);
        if name.ends_with('/') {
            std::fs::create_dir_all(&target).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        }
        if member.is_symlink() {
            let data = read_member_limited(&mut member, 4096)?;
            let link = String::from_utf8(data)
                .map_err(|_| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "符号链接目标不是 UTF-8".to_string()))?;
            validate_link_target(relative, &link)?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&link, &target).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        } else {
            let mut output =
                std::fs::File::create(&target).map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            let mut written = 0u64;
            let mut buffer = [0u8; 1024 * 1024];
            loop {
                let size = member
                    .read(&mut buffer)
                    .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
                if size == 0 {
                    break;
                }
                written += size as u64;
                if written > MAX_ARCHIVE_MEMBER_SIZE {
                    return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("归档成员实际解压大小超过 2 GiB: {}", name));
                }
                add_archive_bytes(&mut total, size as u64)?;
                output
                    .write_all(&buffer[..size])
                    .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Some(mode) = member.unix_mode() {
                    std::fs::set_permissions(
                        &target,
                        std::fs::Permissions::from_mode(sanitized_mode(mode)),
                    )
                    .map_err(|e| XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
                }
            }
        }
        count += 1;
    }
    Ok(count)
}

pub fn validate_payload_path(rel: &str) -> Result<()> {
    validate_relative_path(rel)?;
    if rel == ".xpn" || rel.starts_with(".xpn/") {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("payload 占用保留路径: {:?}", rel));
    }
    Ok(())
}
pub fn validate_link_target(rel: &str, target: &str) -> Result<()> {
    use std::path::Component;
    let target_path = Path::new(target);
    if target_path.is_absolute() || target.contains('\\') {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("符号链接 {} 使用非法绝对目标: {}", rel, target));
    }
    let mut depth = Path::new(rel)
        .parent()
        .map(|p| p.components().count())
        .unwrap_or(0);
    for component in target_path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                if depth == 0 {
                    return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("符号链接 {} 逃逸出安装前缀: {}", rel, target));
                }
                depth -= 1;
            }
            _ => return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("符号链接 {} 目标非法: {}", rel, target)),
        }
    }
    Ok(())
}
pub fn validate_payload_hashes(hashes: &serde_json::Value) -> Result<()> {
    if hashes["algorithm"].as_str() != Some("sha256") {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "hashes.algorithm 必须为 sha256".to_string());
    }
    let files = hashes["files"]
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "hashes.files 不是对象".to_string()))?;
    let links = hashes["links"]
        .as_object()
        .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", "hashes.links 不是对象".to_string()))?;
    let mut paths = BTreeSet::new();
    for (rel, digest) in files {
        validate_payload_path(rel)?;
        if !digest
            .as_str()
            .map(|v| v.len() == 64 && v.chars().all(|c| c.is_ascii_hexdigit()))
            .unwrap_or(false)
        {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("文件 {} 的 sha256 非法", rel));
        }
        if !paths.insert(rel.as_str()) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("payload 路径重复: {}", rel));
        }
    }
    for (rel, target) in links {
        validate_payload_path(rel)?;
        let target = target
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", format!("符号链接 {} 的目标不是字符串", rel)))?;
        validate_link_target(rel, target)?;
        if !paths.insert(rel.as_str()) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("payload 路径重复: {}", rel));
        }
    }
    for rel in &paths {
        let mut parent = Path::new(rel).parent();
        while let Some(path) = parent {
            if path.as_os_str().is_empty() {
                break;
            }
            let ancestor = path.to_string_lossy().replace('\\', "/");
            if paths.contains(ancestor.as_str()) {
                return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("payload 路径碰撞: {} 与 {}", ancestor, rel));
            }
            parent = path.parent();
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RosBuildConfig {
    pub distribution: String,
    pub overlays: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BuildConfig {
    pub system: String,
    pub build_type: String,
    pub linkage: String,
    #[serde(default)]
    pub features: BTreeMap<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ros: Option<RosBuildConfig>,
}

pub fn ros_error(code: &str, field: &str, message: impl Into<String>) -> XpkgError {
    coded_err(code, "build_environment", Some(field), message)
}

pub fn validate_ros_build(config: &RosBuildConfig) -> Result<()> {
    let dist_re = Regex::new(r"^[a-z][a-z0-9_]*$").unwrap();
    if !dist_re.is_match(&config.distribution) {
        return Err(ros_error(
            "E_ROS_DISTRIBUTION_INVALID",
            "/build/ros/distribution",
            format!("build.ros.distribution 非法: {:?}", config.distribution),
        ));
    }
    let mut seen = BTreeSet::new();
    for item in &config.overlays {
        parse_overlay_variant(item)?;
        if !seen.insert(item.clone()) {
            return Err(ros_error(
                "E_ROS_OVERLAY_INVALID",
                "/build/ros/overlays",
                format!("build.ros.overlays 存在重复项: {}", item),
            ));
        }
    }
    Ok(())
}

/// `name@version#build_id` 精确 overlay 变体。
pub fn parse_overlay_variant(text: &str) -> Result<(String, String, String)> {
    let (name, rest) = text.split_once('@').ok_or_else(|| {
        ros_error(
            "E_ROS_OVERLAY_INVALID",
            "/build/ros/overlays",
            format!("overlay 变体必须是 name@version#build_id: {:?}", text),
        )
    })?;
    let (version, build_id) = rest.split_once('#').ok_or_else(|| {
        ros_error(
            "E_ROS_OVERLAY_INVALID",
            "/build/ros/overlays",
            format!("overlay 变体缺少 #build_id: {:?}", text),
        )
    })?;
    let name_re = Regex::new(r"^[a-z0-9][a-z0-9._-]*$").unwrap();
    let build_re = Regex::new(r"^[a-z0-9][a-z0-9-]*$").unwrap();
    if !name_re.is_match(name) || !build_re.is_match(build_id) {
        return Err(ros_error(
            "E_ROS_OVERLAY_INVALID",
            "/build/ros/overlays",
            format!("overlay 变体名称或 build_id 非法: {:?}", text),
        ));
    }
    parse_version(version).map_err(|error| {
        ros_error(
            "E_ROS_OVERLAY_INVALID",
            "/build/ros/overlays",
            format!("overlay 变体版本非法: {:?}: {}", text, error),
        )
    })?;
    Ok((name.to_string(), version.to_string(), build_id.to_string()))
}
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BuildSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linkage: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub features: BTreeMap<String, serde_json::Value>,
}
impl BuildSelector {
    /// Selector 与候选项的构建字段一致（build_type/linkage/features）。
    pub fn matches_build_fields(
        &self,
        build_type: &str,
        linkage: &str,
        features: Option<&BTreeMap<String, serde_json::Value>>,
    ) -> bool {
        self.build_type.as_deref().is_none_or(|value| value == build_type)
            && self.linkage.as_deref().is_none_or(|value| value == linkage)
            && self.features.iter().all(|(key, value)| {
                features.is_some_and(|map| map.get(key) == Some(value))
            })
    }

    /// 工作区/构建阶段的 Xpkg 匹配（build.rs 三处调用共用）。
    pub fn matches_xpkg_selector(&self, xpkg: &Xpkg) -> bool {
        let build_id = default_build_id(xpkg);
        let build_type = xpkg
            .build
            .as_ref()
            .map(|build| build.build_type.as_str())
            .unwrap_or("release");
        let linkage = xpkg
            .build
            .as_ref()
            .map(|build| build.linkage.as_str())
            .unwrap_or("shared");
        self.build_id.as_deref().is_none_or(|id| id == build_id)
            && self.matches_build_fields(
                build_type,
                linkage,
                xpkg.build.as_ref().map(|build| &build.features),
            )
    }

    /// IndexEntry 的 build_config 匹配（resolve/preflight 共用）。
    pub fn matches_json_config(&self, build_id: &str, build_config: &serde_json::Value) -> bool {
        self.build_id.as_deref().is_none_or(|id| id == build_id)
            && self.build_type.as_deref().is_none_or(|value| build_config["build_type"] == value)
            && self.linkage.as_deref().is_none_or(|value| build_config["linkage"] == value)
            && self.features.iter().all(|(key, value)| build_config["features"][key] == *value)
    }
}

pub fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn binding_pointer(id: &str, field: &str) -> String {
    format!(
        "/environment_bindings/{}/{}",
        id.replace('~', "~0").replace('/', "~1"),
        field
    )
}

pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\"'\"'"))
}

pub fn shell_quote_if_safe(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_./:@#%+=,-".contains(c))
    {
        value.to_string()
    } else {
        shell_quote(value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub os: String,
    pub os_version: String,
    pub arch: String,
    pub libc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub libc_min: Option<String>,
    #[serde(default)]
    pub loader: String,
    #[serde(default)]
    pub cpp_abi: String,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BuildTool {
    pub path: String,
    pub version: String,
    pub arch: String,
}
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Dependency {
    pub range: String,
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildSelector>,
}
impl Dependency {
    pub fn package(range: String) -> Self {
        Self {
            range,
            provider: "package".into(),
            scope: None,
            environment: None,
            build: None,
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FullDependency {
    range: String,
    provider: String,
    #[serde(default)]
    scope: Option<String>,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    build: Option<BuildSelector>,
}
impl<'de> Deserialize<'de> for Dependency {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        if let Some(range) = value.as_str() {
            return Ok(Dependency::package(range.to_string()));
        }
        let full: FullDependency =
            serde_json::from_value(value).map_err(serde::de::Error::custom)?;
        Ok(Dependency {
            range: full.range,
            provider: full.provider,
            scope: full.scope,
            environment: full.environment,
            build: full.build,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Xpkg {
    pub spec: String,
    pub name: String,
    pub version: String,
    pub codename: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub pkg_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maintainer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build: Option<BuildConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_config_hash: Option<String>,
    /// C-DEC-04 / D15：ROS 构建环境摘要（64-hex），非 ROS 缺省。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_environment_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Target>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub build_tools: BTreeMap<String, BuildTool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cmake_args: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_paths: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependencies: BTreeMap<String, Dependency>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub dependency_scopes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub prerequisites: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conffiles: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directories: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hooks: BTreeMap<String, String>,
    #[serde(skip)]
    pub instance_id: Option<String>,
}

pub const HOOK_PHASES: [&str; 4] = ["pre_install", "post_install", "pre_remove", "post_remove"];
pub const PKG_TYPES: [&str; 6] = [
    "shared_library",
    "static_library",
    "executable",
    "ros",
    "resource",
    "meta",
];

pub fn default_build_id(xpkg: &Xpkg) -> String {
    if let Some(id) = &xpkg.build_id {
        return id.clone();
    }
    if matches!(xpkg.pkg_type.as_str(), "resource" | "meta") {
        return "default".into();
    }
    let build_type = xpkg
        .build
        .as_ref()
        .map(|b| b.build_type.as_str())
        .unwrap_or("release");
    let linkage = xpkg
        .build
        .as_ref()
        .map(|b| b.linkage.as_str())
        .unwrap_or_else(|| {
            if xpkg.pkg_type == "static_library" {
                "static"
            } else {
                "shared"
            }
        });
    let libc = xpkg
        .target
        .as_ref()
        .map(|t| t.libc.as_str())
        .unwrap_or("glibc");
    format!("{}-{}-{}", build_type, linkage, libc)
}
pub fn build_config_value(xpkg: &Xpkg) -> serde_json::Value {
    let mut value = xpkg.build.as_ref().map(|build| serde_json::to_value(build).unwrap()).unwrap_or_else(|| serde_json::json!({
        "system": xpkg.build_system.clone().unwrap_or_else(|| "none".into()),
        "build_type": if matches!(xpkg.pkg_type.as_str(), "resource" | "meta") { "none" } else { "release" },
        "linkage": if matches!(xpkg.pkg_type.as_str(), "resource" | "meta") { "none" } else if xpkg.pkg_type == "static_library" { "static" } else { "shared" },
        "features": {},
    }));
    value["target"] = serde_json::to_value(&xpkg.target).unwrap();
    value
}
pub fn build_config_hash(xpkg: &Xpkg) -> String {
    sha256_bytes(
        serde_json::to_string(&build_config_value(xpkg))
            .unwrap()
            .as_bytes(),
    )
}
/// O2-04 / REF-SEC-002：统一、带容器版本门与归档完整性校验的成员读取入口。
pub fn read_archive_member(package: &Path, member: &str, max_size: u64) -> Result<Vec<u8>> {
    let file = std::fs::File::open(package).map_err(|error| {
        XpkgError::io_categorized(
            "E_XPKG_INVALID",
            "invalid_document",
            &error,
            format!("无法读取归档 {}: {}", package.display(), error),
        )
    })?;
    let mut archive = zip::ZipArchive::new(file).map_err(|error| {
        XpkgError::io_categorized(
            "E_XPKG_INVALID",
            "invalid_document",
            &error,
            format!("不是合法归档 {}: {}", package.display(), error),
        )
    })?;
    check_container_comment(archive.comment(), Container::Zxp, package)?;
    validate_zip_archive(&mut archive, package)?;
    let mut entry = archive.by_name(member).map_err(|_| {
        XpkgError::new_categorized(
            "E_XPKG_INVALID",
            "invalid_document",
            format!("包内缺少 {}: {}", member, package.display()),
        )
    })?;
    read_member_limited(&mut entry, max_size)
}

/// 统一严格读取包内 `.xpn/hashes.json`（拒绝重复字段/超限/非普通归档成员）。
pub fn read_strict_hashes(package: &Path) -> Result<serde_json::Value> {
    let data = read_archive_member(package, ".xpn/hashes.json", MAX_METADATA_SIZE)?;
    crate::json_io::parse_strict_json(&data, &format!("包内 .xpn/hashes.json: {}", package.display()))
        .map_err(|error| {
            XpkgError::new_categorized(
                "E_XPKG_INVALID",
                "invalid_document",
                format!("包内 .xpn/hashes.json 非法: {}", error),
            )
        })
}

pub fn load_xpkg(path: &Path) -> Result<Xpkg> {
    let value = crate::json_io::read_strict_json(path)
        .map_err(|error| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", format!("xpkg.json 字段错误: {}", error)))?;
    let xpkg: Xpkg = serde_json::from_value(value)
        .map_err(|e| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", format!("xpkg.json 字段错误: {}", e)))?;
    validate_xpkg(&xpkg)?;
    Ok(xpkg)
}
pub fn validate_xpkg(x: &Xpkg) -> Result<()> {
    if !spec_supported(&x.spec) {
        return Err(unsupported(format!(
            "spec 版本不符: {}；仅支持 xpn/4",
            x.spec
        )));
    }
    if x.kind != "xpkg" {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("xpkg 对象 type 必须为 xpkg: {}", x.kind));
    }
    let name_re = Regex::new(r"^[a-z0-9][a-z0-9._-]*$").unwrap();
    if !name_re.is_match(&x.name) {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("包名非法: {}", x.name));
    }
    parse_version(&x.version)?;
    if !Regex::new(r"^[a-z][a-z0-9-]*$")
        .unwrap()
        .is_match(&x.codename)
    {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("codename 非法: {}", x.codename));
    }
    for (field, value) in [
        ("description", &x.description),
        ("maintainer", &x.maintainer),
        ("license", &x.license),
    ] {
        if value
            .as_deref()
            .is_some_and(|text| text.contains(['\r', '\n']))
        {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{} 必须是单行文本", field));
        }
    }
    let prerequisite_re = Regex::new(r"^[a-z0-9][a-z0-9+._-]*$").unwrap();
    for name in x.prerequisites.keys() {
        if !prerequisite_re.is_match(name) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("前置项名称非法: {:?}", name));
        }
    }
    for relative in &x.conffiles {
        if relative.contains(['\r', '\n', '\0']) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("conffiles 路径包含控制字符: {:?}", relative));
        }
        validate_payload_path(relative)?;
    }
    let mut directories = std::collections::BTreeSet::new();
    for relative in &x.directories {
        if relative.contains(['\r', '\n', '\0']) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("directories 路径包含控制字符: {:?}", relative));
        }
        validate_payload_path(relative)?;
        if !directories.insert(relative) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("directories 路径重复: {}", relative));
        }
    }
    if !PKG_TYPES.contains(&x.pkg_type.as_str()) {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("未知项目类型: {}", x.pkg_type));
    }
    if x.build_system
        .as_deref()
        .is_some_and(|s| !["cmake", "colcon"].contains(&s))
    {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "build_system 仅支持 cmake/colcon".to_string());
    }
    let id = default_build_id(x);
    if !Regex::new(r"^[a-z0-9][a-z0-9-]*$").unwrap().is_match(&id) {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("build_id 非法: {}", id));
    }
    if let Some(build) = &x.build {
        if !["cmake", "colcon"].contains(&build.system.as_str())
            || !["release", "debug"].contains(&build.build_type.as_str())
            || !["shared", "static"].contains(&build.linkage.as_str())
        {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: build 配置非法", x.name));
        }
        if x.build_system
            .as_deref()
            .is_some_and(|system| system != build.system)
        {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: build_system 与 build.system 不一致", x.name));
        }
        if let Some(ros) = &build.ros {
            validate_ros_build(ros)?;
        }
    }
    if let Some(target) = &x.target {
        if !["amd64", "arm64", "all"].contains(&target.arch.as_str())
            || !["glibc", "musl"].contains(&target.libc.as_str())
            || (!target.cpp_abi.is_empty()
                && !["cxx11", "cxx98"].contains(&target.cpp_abi.as_str()))
        {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: target 平台约束非法", x.name));
        }
    }
    let build_id_re = Regex::new(r"^[a-z0-9][a-z0-9-]*$").unwrap();
    for (name, dep) in &x.dependencies {
        if !name_re.is_match(name) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("依赖名非法: {}", name));
        }
        if !["package", "system"].contains(&dep.provider.as_str()) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: provider 仅支持 package/system", name));
        }
        if dep
            .scope
            .as_deref()
            .is_some_and(|s| !["private", "shared"].contains(&s))
        {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: scope 非法", name));
        }
        if dep.provider == "system" && dep.environment.as_deref().unwrap_or("").is_empty() {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: system provider 必须指定 environment", name));
        }
        if dep.provider == "system" && dep.build.is_some() {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: system provider 不支持 build selector", name));
        }
        if dep.provider == "package" && dep.environment.is_some() {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: package provider 不应指定 environment", name));
        }
        if let Some(selector) = &dep.build {
            if selector
                .build_id
                .as_deref()
                .is_some_and(|id| !build_id_re.is_match(id))
            {
                return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: build selector ID 非法", name));
            }
        }
        if let (Some(legacy), Some(current)) = (x.dependency_scopes.get(name), &dep.scope) {
            if legacy != current {
                return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: 对象 scope 与 dependency_scopes 冲突", name));
            }
        }
    }
    for name in x.dependency_scopes.keys() {
        if !x.dependencies.contains_key(name) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!(
                "dependency_scopes 中 {} 不在 dependencies 中",
                name
            ));
        }
    }
    for (phase, member) in &x.hooks {
        if !HOOK_PHASES.contains(&phase.as_str()) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("未知 hooks 阶段: {}", phase));
        }
        if member != &format!("hooks/{}", phase) {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("hooks.{} 必须指向 hooks/{}", phase, phase));
        }
    }
    Ok(())
}

/// C-DEC-04 / D15：打包态/发布链上的 ROS 包必须携带 64-hex 小写构建环境摘要。
/// 源项目在 build 前允许缺省（由 build 计算并写入），因此本校验只在 pack 之后
/// 的 zxp/index/contract 链路调用。
pub fn validate_xpkg_build_environment(x: &Xpkg) -> Result<()> {
    if let Some(value) = &x.build_environment_sha256 {
        if !(value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: build_environment_sha256 必须为 64-hex 小写", x.name));
        }
    } else if x.pkg_type == "ros" || x.build_system.as_deref() == Some("colcon") {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("{}: ROS 包缺少 build_environment_sha256（C-DEC-04）", x.name));
    }
    Ok(())
}
pub fn dependency_scope(xpkg: &Xpkg, name: &str, dependency: &Dependency) -> Option<String> {
    dependency
        .scope
        .clone()
        .or_else(|| xpkg.dependency_scopes.get(name).cloned())
}

pub fn parse_version(text: &str) -> Result<(u64, u64, u64)> {
    crate::range::parse_version(text)
}
pub fn version_satisfies(version: &str, range: &str) -> bool {
    crate::range::range_satisfies(version, range)
}
pub fn pkg_filename(x: &Xpkg, arch: &str) -> String {
    let id = default_build_id(x);
    let suffix = if id == "release-shared-glibc" || id == "default" {
        String::new()
    } else {
        format!("_{}", id)
    };
    format!(
        "{}_{}-v{}{}_{}.zxp",
        x.name, x.codename, x.version, suffix, arch
    )
}
pub fn instance_scope(instance_id: &str) -> Option<&str> {
    instance_id.split_once('/').map(|(scope, _)| scope)
}
pub fn instance_payload_path(instance_id: &str, relative: &str) -> Result<String> {
    let instance = crate::identity::InstanceId::parse(instance_id)?;
    crate::identity::PackageRelativePath::parse(relative)?;
    validate_payload_path(relative)?;
    let Some(scope) = instance.scope() else {
        return Ok(relative.to_string());
    };
    let build_id = instance
        .build_id()
        .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", format!("私有实例缺少 build_id: {}", instance_id)))?;
    let (first, rest) = relative.split_once('/').unwrap_or((relative, ""));
    if ["lib", "include", "share", "bin", "sbin", "libexec"].contains(&first) {
        Ok(if rest.is_empty() {
            format!("{}/{}/{}", first, scope, build_id)
        } else {
            format!("{}/{}/{}/{}", first, scope, build_id, rest)
        })
    } else {
        Ok(format!("private/{}/{}/{}", scope, build_id, relative))
    }
}
pub fn instance_link_target(instance_id: &str, relative: &str, target: &str) -> Result<String> {
    validate_link_target(relative, target)?;
    if instance_scope(instance_id).is_none() {
        return Ok(target.to_string());
    }
    let parent = Path::new(relative)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let joined = parent.join(target).to_string_lossy().replace('\\', "/");
    let mut original = Vec::new();
    for component in joined.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                original
                    .pop()
                    .ok_or_else(|| XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", format!("符号链接 {} 逃逸安装前缀", relative)))?;
            }
            normal => original.push(normal),
        }
    }
    let original_target = original.join("/");
    validate_payload_path(&original_target)?;
    let final_target = instance_payload_path(instance_id, &original_target)?;
    let final_link = instance_payload_path(instance_id, relative)?;
    let link_parent = Path::new(&final_link)
        .parent()
        .unwrap_or_else(|| Path::new(""));
    let from: Vec<_> = link_parent
        .to_string_lossy()
        .split('/')
        .filter(|part| !part.is_empty())
        .map(str::to_string)
        .collect();
    let to: Vec<_> = final_target.split('/').map(str::to_string).collect();
    let common = from
        .iter()
        .zip(&to)
        .take_while(|(left, right)| left == right)
        .count();
    let mut relative = vec!["..".to_string(); from.len() - common];
    relative.extend(to[common..].iter().cloned());
    let result = if relative.is_empty() {
        ".".into()
    } else {
        relative.join("/")
    };
    validate_link_target(&final_link, &result)?;
    Ok(result)
}

pub fn validate_release_component(field: &str, value: &str) -> Result<()> {
    let mut components = Path::new(value).components();
    let single_component = matches!(components.next(), Some(std::path::Component::Normal(_)))
        && components.next().is_none();
    if !single_component
        || value.contains('/')
        || value.contains('\\')
        || value.chars().any(|character| character.is_control())
    {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!(
            "release {} 必须是单个安全文件名片段: {:?}",
            field, value
        ));
    }
    Ok(())
}

pub fn media_filename(
    name: &str,
    profile: &str,
    codename: &str,
    version: &str,
    arch: &str,
) -> String {
    format!(
        "{}_{}_{}-v{}_{}.xpse",
        name, profile, codename, version, arch
    )
}
pub fn sha256_file(path: &Path) -> Result<String> {
    use sha2::Digest;
    let mut file = std::fs::File::open(path)
        .map_err(|e| XpkgError::io_categorized("E_XPKG_INVALID", "invalid_document", &e, format!("无法读取 {}: {}", path.display(), e)))?;
    let mut hash = sha2::Sha256::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let size = file
            .read(&mut buffer)
            .map_err(|e| XpkgError::io_categorized("E_XPKG_INVALID", "invalid_document", &e, format!("无法读取 {}: {}", path.display(), e)))?;
        if size == 0 {
            break;
        }
        hash.update(&buffer[..size]);
    }
    Ok(format!("{:x}", hash.finalize()))
}
pub fn sha256_bytes(data: &[u8]) -> String {
    use sha2::Digest;
    format!("{:x}", sha2::Sha256::digest(data))
}

thread_local! {
    static EXECUTION_TIME: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

fn query_utc_clock() -> Result<String> {
    let output = std::process::Command::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .map_err(|error| {
            coded_err(
                "E_CLOCK_UNAVAILABLE",
                "clock",
                None,
                format!("系统时钟不可用: {}", error),
            )
        })?;
    if !output.status.success() {
        return Err(coded_err(
            "E_CLOCK_UNAVAILABLE",
            "clock",
            None,
            format!("系统时钟命令失败: {}", output.status),
        ));
    }
    let text = String::from_utf8(output.stdout).map_err(|_| {
        coded_err(
            "E_CLOCK_UNAVAILABLE",
            "clock",
            None,
            "系统时钟输出不是 UTF-8".to_string(),
        )
    })?;
    let text = text.trim_end_matches(['\r', '\n']).to_string();
    if !is_utc_iso8601(&text) {
        return Err(coded_err(
            "E_CLOCK_UNAVAILABLE",
            "clock",
            None,
            format!("系统时钟输出格式非法: {:?}", text),
        ));
    }
    if text.as_str() <= "1970-01-01T00:00:00Z" {
        return Err(coded_err(
            "E_CLOCK_PRE_EPOCH",
            "clock",
            None,
            format!("系统时钟未晚于 Unix epoch: {}", text),
        ));
    }
    Ok(text)
}

/// 新业务在创建 operation/事务前调用一次，捕获本次执行的唯一时间值；
/// 事务内所有时间字段复用该值，不再读取可失败的墙钟。
pub fn capture_execution_time() -> Result<String> {
    let value = query_utc_clock()?;
    EXECUTION_TIME.with(|slot| {
        *slot.borrow_mut() = Some(value.clone());
    });
    Ok(value)
}

pub fn cached_execution_time() -> Option<String> {
    EXECUTION_TIME.with(|slot| slot.borrow().clone())
}

pub fn ensure_execution_time() -> Result<()> {
    if cached_execution_time().is_none() {
        let _ = capture_execution_time()?;
    }
    Ok(())
}

/// 协议时间戳统一为 `YYYY-MM-DDTHH:MM:SSZ`（冻结 Schema 的要求）。
pub fn now_utc_iso() -> Result<String> {
    if let Some(value) = cached_execution_time() {
        return Ok(value);
    }
    query_utc_clock()
}

/// 严格校验冻结 Schema 的时间格式与日历合法性（不依赖宿主 `date`）。
pub fn is_utc_iso8601(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return false;
    }
    let part = |start: usize, end: usize| -> Option<i64> {
        let slice = &text[start..end];
        if !slice.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        slice.parse::<i64>().ok()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        part(0, 4),
        part(5, 7),
        part(8, 10),
        part(11, 13),
        part(14, 16),
        part(17, 19),
    ) else {
        return false;
    };
    if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if leap => 29,
        _ => 28,
    };
    (1..=days).contains(&day)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn comment_error(comment: &[u8], container: Container) -> XpkgError {
        check_container_comment(comment, container, Path::new("fixture.zxp")).unwrap_err()
    }

    #[test]
    fn container_version_gate_accepts_only_v4() {
        check_container_comment(b"zxp/4", Container::Zxp, Path::new("ok.zxp")).unwrap();
        check_container_comment(b"xpse/4", Container::Xpse, Path::new("ok.xpse")).unwrap();
    }

    #[test]
    fn container_version_gate_rejects_old_and_unknown_versions() {
        for comment in [
            &b"zxp/2"[..],
            b"zxp/3",
            b"xpse/2",
            b"xpse/3",
            b"zxp/5",
            b"",
            b"not-a-container",
        ] {
            let error = comment_error(comment, Container::Zxp);
            assert_eq!(error.code, "E_VERSION_UNSUPPORTED");
            assert!(error.message.contains("zxp/4"), "{}", error.message);
        }
        let error = comment_error(b"zxp/4", Container::Xpse);
        assert_eq!(error.code, "E_VERSION_UNSUPPORTED");
        let empty = comment_error(b"", Container::Xpse);
        assert!(empty.message.contains("<缺失>"), "{}", empty.message);
    }

    #[test]
    fn archive_total_limit_is_checked_without_large_allocation() {
        let mut total = MAX_ARCHIVE_TOTAL_SIZE - 1;
        assert!(add_archive_bytes(&mut total, 1).is_ok());
        assert!(add_archive_bytes(&mut total, 1).is_err());
        let mut overflowing = u64::MAX;
        assert!(add_archive_bytes(&mut overflowing, 1).is_err());
    }

    #[test]
    fn streaming_replacement_handles_chunk_boundaries_and_ordered_markers() {
        let mut content = vec![b'x'; 64 * 1024 - 3];
        content.extend_from_slice(b"@XPN_PREFIX@");
        let mut input = std::io::Cursor::new(content.clone());
        let mut total = 0;
        let inspection =
            inspect_stream(&mut input, MAX_ARCHIVE_MEMBER_SIZE, &mut total, true).unwrap();
        assert!(inspection.is_text);
        assert_eq!(inspection.size, content.len() as u64);
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        replace_stream_to_path(
            &mut std::io::Cursor::new(content),
            &output,
            &[(b"@XPN_PREFIX@", b"@XPN_SCOPE@"), (b"@XPN_SCOPE@", b"done")],
        )
        .unwrap();
        let mut expected = vec![b'x'; 64 * 1024 - 3];
        expected.extend_from_slice(b"done");
        assert_eq!(std::fs::read(output).unwrap(), expected);

        let mut binary = std::io::Cursor::new(vec![0xff, 0x00, 0x01]);
        assert!(
            !inspect_stream(&mut binary, 1024, &mut 0, true)
                .unwrap()
                .is_text
        );
    }

    #[test]
    fn streaming_replacement_matches_reference_semantics() {
        fn reference(input: &[u8], replacements: &[(&[u8], &[u8])]) -> (Vec<u8>, usize) {
            let mut output = Vec::new();
            let mut cursor = 0usize;
            let mut hits = 0usize;
            loop {
                let mut best: Option<(usize, usize)> = None;
                for (index, (from, _)) in replacements.iter().enumerate() {
                    if let Some(relative) = input[cursor..].windows(from.len()).position(|window| window == *from) {
                        let position = cursor + relative;
                        if best.is_none_or(|(current, _)| position < current) {
                            best = Some((position, index));
                        }
                    }
                }
                match best {
                    Some((position, index)) => {
                        output.extend_from_slice(&input[cursor..position]);
                        output.extend_from_slice(replacements[index].1);
                        cursor = position + replacements[index].0.len();
                        hits += 1;
                    }
                    None => {
                        output.extend_from_slice(&input[cursor..]);
                        break;
                    }
                }
            }
            (output, hits)
        }

        let replacements: &[(&[u8], &[u8])] = &[
            (b"@A@", b"1"),
            (b"@A@B@", b"2"),
            (b"@B@", b"3"),
            (b"@MISSING@", b"x"),
            (b"@XPN_PREFIX@", b"/opt/demo"),
        ];
        let unit = b"head @A@B@ mid @B@ @MISSING@ @A@ @XPN_PREFIX@ tail\n";
        for total in [0usize, 1, 17, 64 * 1024 - 3, 64 * 1024, 70_000] {
            let mut input = Vec::new();
            while input.len() < total {
                let remaining = total - input.len();
                let take = remaining.min(unit.len());
                input.extend_from_slice(&unit[..take]);
            }
            let (expected, expected_hits) = reference(&input, replacements);
            let mut output = Vec::new();
            let outcome = replace_stream(&mut std::io::Cursor::new(&input), &mut output, replacements).unwrap();
            assert_eq!(output, expected, "bytes mismatch at total={total}");
            assert_eq!(outcome.replacements, expected_hits, "hits mismatch at total={total}");
            assert_eq!(outcome.written, expected.len() as u64, "written mismatch at total={total}");
            assert_eq!(outcome.sha256, sha256_bytes(&expected), "digest mismatch at total={total}");
        }
    }

    #[test]
    fn payload_paths_must_be_lexically_normalized() {
        for value in ["a/b", ".hidden/file", "a//b"] {
            let expected = value != "a//b";
            assert_eq!(validate_payload_path(value).is_ok(), expected);
        }
        for value in ["", "a/b/", "/a/b", "a/./b", "a/../b", "a\\b"] {
            assert!(validate_payload_path(value).is_err());
        }
    }

    #[test]
    fn xpkg_requires_envelope_type_and_pkg_type() {
        let legacy = serde_json::json!({
            "spec": "xpn/4", "type": "resource", "name": "demo",
            "version": "0.1.0", "codename": "dev",
        });
        assert!(serde_json::from_value::<Xpkg>(legacy).is_err());

        let wrong_kind: Xpkg = serde_json::from_value(serde_json::json!({
            "spec": "xpn/4", "type": "resource", "pkg_type": "resource",
            "name": "demo", "version": "0.1.0", "codename": "dev",
        }))
        .unwrap();
        assert!(validate_xpkg(&wrong_kind)
            .unwrap_err()
            .message
            .contains("type 必须为 xpkg"));

        let valid: Xpkg = serde_json::from_value(serde_json::json!({
            "spec": "xpn/4", "type": "xpkg", "pkg_type": "resource",
            "name": "demo", "version": "0.1.0", "codename": "dev",
        }))
        .unwrap();
        assert!(validate_xpkg(&valid).is_ok());
    }

    #[test]
    fn build_selector_matching_rules() {
        let xpkg = Xpkg {
            spec: "xpn/4".into(),
            name: "demo".into(),
            version: "0.1.0".into(),
            codename: "dev".into(),
            kind: "xpkg".into(),
            pkg_type: "executable".into(),
            build: Some(BuildConfig {
                system: "cmake".into(),
                build_type: "release".into(),
                linkage: "shared".into(),
                features: BTreeMap::from([("simd".into(), serde_json::json!(true))]),
                ros: None,
            }),
            ..Default::default()
        };
        let mut selector = BuildSelector::default();
        assert!(selector.matches_xpkg_selector(&xpkg));
        selector.build_id = Some(default_build_id(&xpkg));
        assert!(selector.matches_xpkg_selector(&xpkg));
        selector.build_type = Some("debug".into());
        assert!(!selector.matches_xpkg_selector(&xpkg));
        selector.build_type = Some("release".into());
        selector.linkage = Some("static".into());
        assert!(!selector.matches_xpkg_selector(&xpkg));
        selector.linkage = None;
        selector.features.insert("simd".into(), serde_json::json!(false));
        assert!(!selector.matches_xpkg_selector(&xpkg));
        selector.features.clear();
        selector.features.insert("simd".into(), serde_json::json!(true));
        assert!(selector.matches_xpkg_selector(&xpkg));

        let config = build_config_value(&xpkg);
        assert!(selector.matches_json_config(&default_build_id(&xpkg), &config));
        assert!(!selector.matches_json_config("other-build", &config));
        selector.build_type = Some("debug".into());
        assert!(!selector.matches_json_config(&default_build_id(&xpkg), &config));
        assert!(is_sha256(&sha256_bytes(b"demo")));
        assert!(!is_sha256("ABCDEF"));
        assert_eq!(binding_pointer("app/demo~1", "expected_version"), "/environment_bindings/app~1demo~01/expected_version");
        assert_eq!(shell_quote("a'b"), "'a'\"'\"'b'");
        assert_eq!(shell_quote_if_safe("a/b"), "a/b");
        assert_eq!(shell_quote_if_safe("a b"), "'a b'");
    }
}
