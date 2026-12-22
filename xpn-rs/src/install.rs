//! xpn install / check / undo / remove / list / show。

use crate::index::IndexEntry;
use crate::pack::host_arch;
use crate::state::{deviation, PkgInfo, State, StateDb};
use crate::transaction;
use crate::xpkg::{sha256_file, version_satisfies, Result, Xpkg, XpkgError, SPEC_VERSION};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

// ---------- 介质 ----------

// ---------- 前置项检查 ----------

fn check_environment(def: &Value, constraint: &str) -> Vec<String> {
    let mut problems = Vec::new();
    let name = def["name"].as_str().unwrap_or("?");
    let hint = def["install_hint"].as_str().unwrap_or("");
    let kind = def["version_kind"].as_str().unwrap_or("named");
    let sub = |p: &str| p.replace("{value}", constraint);
    if let Some(files) = def["probe"]["files"].as_array() {
        for file in files {
            let path = sub(file.as_str().unwrap_or(""));
            if !Path::new(&path).exists() {
                problems.push(format!(
                    "探测类前置项 {}: 文件不存在 {}({})",
                    name, path, hint
                ));
            }
        }
    }
    if let Some(libs) = def["probe"]["libraries"].as_array() {
        for lib in libs {
            let lib = lib.as_str().unwrap_or("");
            let found = std::process::Command::new("ldconfig")
                .arg("-p")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).contains(lib))
                .unwrap_or(false)
                || ["/usr/lib", "/usr/local/lib", "/lib"].iter().any(|d| {
                    walkdir::WalkDir::new(d)
                        .into_iter()
                        .flatten()
                        .any(|e| e.file_name().to_string_lossy().contains(lib))
                });
            if !found {
                problems.push(format!("探测类前置项 {}: 库未找到 {}", name, lib));
            }
        }
    }
    if let Some(commands) = def["probe"]["commands"].as_array() {
        for command in commands {
            let command = sub(command.as_str().unwrap_or(""));
            let found = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("command -v {}", command))
                .status()
                .map(|status| status.success())
                .unwrap_or(false);
            if !found {
                problems.push(format!("探测类前置项 {}: 命令不存在 {}", name, command));
            }
        }
    }
    if let Some(header) = def["probe"]["header_symbols"].as_object() {
        let file = sub(header["file"].as_str().unwrap_or(""));
        match std::fs::read_to_string(&file) {
            Ok(text) => {
                for symbol in header["symbols"].as_array().into_iter().flatten() {
                    let symbol = symbol.as_str().unwrap_or("");
                    if !text.contains(symbol) {
                        problems.push(format!(
                            "探测类前置项 {}: 头文件缺少 {} ({})",
                            name, symbol, file
                        ));
                    }
                }
            }
            Err(_) => problems.push(format!("探测类前置项 {}: 无法读取 {}", name, file)),
        }
    }
    if kind == "named"
        && (constraint.contains('<')
            || constraint.contains('>')
            || constraint.contains('^')
            || constraint.contains('~'))
    {
        problems.push(format!(
            "named 环境 {} 不应使用版本范围 {:?}",
            name, constraint
        ));
    }
    if kind == "semver" && !constraint.is_empty() {
        let command = def["probe"]["version_command"].as_str().map(sub);
        let output = command.and_then(|cmd| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(cmd)
                .output()
                .ok()
                .filter(|output| output.status.success())
        });
        let text = output
            .map(|output| String::from_utf8_lossy(&output.stdout).trim().to_string())
            .unwrap_or_default();
        let version = regex::Regex::new(r"^(\d+\.\d+\.\d+)")
            .unwrap()
            .captures(&text)
            .and_then(|captures| captures.get(1))
            .map(|value| value.as_str().to_string());
        match version {
            Some(version) if version_satisfies(&version, constraint) => {}
            Some(version) => problems.push(format!(
                "探测类前置项 {} 版本不符:需要 {},实际 {}",
                name, constraint, version
            )),
            None => problems.push(format!(
                "探测类前置项 {}: 无法提取 x.y.z 版本(原始输出 {:?})",
                name, text
            )),
        }
    }
    problems
}

fn apt_version(name: &str) -> Option<String> {
    let out = std::process::Command::new("dpkg-query")
        .args(["-W", "-f=${Version}", name])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if v.is_empty() {
        None
    } else {
        Some(v)
    }
}

fn deb_satisfies(installed: &str, range: &str) -> bool {
    // 复用 dpkg --compare-versions(与 Python 版一致)
    for token in range.split_whitespace() {
        let (op, ver) = if let Some(v) = token.strip_prefix(">=") {
            ("ge", v)
        } else if let Some(v) = token.strip_prefix("<=") {
            ("le", v)
        } else if let Some(v) = token.strip_prefix('<') {
            ("lt", v)
        } else if let Some(v) = token.strip_prefix('>') {
            ("gt", v)
        } else {
            ("eq", token)
        };
        let ok = std::process::Command::new("dpkg")
            .args(["--compare-versions", installed, op, ver])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return false;
        }
    }
    true
}

pub fn check_prerequisites(
    entries: &[IndexEntry],
    env_defs: &BTreeMap<String, Value>,
) -> (Vec<String>, Vec<String>) {
    let mut problems = Vec::new();
    let mut missing_apt = Vec::new();
    let mut seen = BTreeSet::new();
    for e in entries {
        for (pname, constraint) in &e.prerequisites {
            if !seen.insert((pname.clone(), constraint.clone())) {
                continue;
            }
            match env_defs.get(pname) {
                Some(def) => problems.extend(check_environment(def, constraint)),
                None => match apt_version(pname) {
                    None => {
                        missing_apt.push(pname.clone());
                        problems.push(format!("缺少系统包: {}(请安装)", pname));
                    }
                    Some(v) => {
                        if !constraint.is_empty() && !deb_satisfies(&v, constraint) {
                            problems.push(format!(
                                "系统包 {} 版本不符: 需要 {},已装 {}",
                                pname, constraint, v
                            ));
                        }
                    }
                },
            }
        }
    }
    (problems, missing_apt)
}

// ---------- 动作判定 ----------

// ---------- 单包安装(tar) ----------

fn managed_deb_name(instance_id: &str, files: &Value) -> String {
    files["deb_name"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| crate::deb::deb_name_for_instance(instance_id))
}

pub fn read_member(pkg: &Path, name: &str) -> Result<Vec<u8>> {
    crate::xpkg::read_archive_member(pkg, name, crate::xpkg::MAX_METADATA_SIZE).map_err(|error| {
        if error.code == "E_PERMISSION_DENIED" {
            error
        } else {
            XpkgError::new_categorized("E_INSTALL_FAILED", "install", error.message)
        }
    })
}

pub(crate) fn read_hashes_strict(pkg: &Path) -> Result<Value> {
    crate::xpkg::read_strict_hashes(pkg).map_err(|error| {
        if error.code == "E_PERMISSION_DENIED" {
            error
        } else {
            XpkgError::new_categorized("E_INSTALL_FAILED", "install", error.message)
        }
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_hook(
    hook: &Path,
    name: &str,
    version: &str,
    old_version: Option<&str>,
    prefix: &str,
    action: &str,
    timeout: u64,
    warn_only: bool,
) -> Result<bool> {
    if !hook.is_file() {
        return Ok(false);
    }
    let out = std::process::Command::new("timeout")
        .arg(timeout.to_string())
        .arg(hook)
        .env("XPN_NAME", name)
        .env("XPN_VERSION", version)
        .env("XPN_VERSION_OLD", old_version.unwrap_or(""))
        .env("XPN_PREFIX", prefix)
        .env("XPN_ACTION", action)
        .output()
        .map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
    if !out.status.success() {
        let msg = format!(
            "{} 钩子失败({}): {}",
            action,
            name,
            String::from_utf8_lossy(&out.stderr).trim()
        );
        if warn_only {
            crate::info!("  警告: {}", msg);
            return Ok(false);
        } else {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", msg);
        }
    }
    Ok(true)
}

pub(crate) fn persist_install_hooks(pkg_path: &Path, xpkg: &Xpkg, hook_dir: &Path) -> Result<()> {
    if hook_dir.exists() {
        crate::atomic_fs::remove_dir_all_synced(hook_dir)?;
    }
    if xpkg.hooks.is_empty() {
        return Ok(());
    }
    crate::atomic_fs::create_dir_all_synced(hook_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(hook_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
    }
    for phase in crate::xpkg::HOOK_PHASES {
        if let Some(member) = xpkg.hooks.get(phase) {
            let data = read_member(pkg_path, member)?;
            let target = hook_dir.join(phase);
            crate::atomic_fs::write_file_synced(&target, &data)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
                crate::atomic_fs::fsync_file(&target)?;
            }
        }
    }
    Ok(())
}

// ---------- 主流程 ----------

fn rooted_probe(text: &str, original_root: &str, target_root: &str) -> String {
    if text.starts_with('/') {
        text.replacen(original_root, target_root, 1)
    } else {
        Path::new(target_root)
            .join(text)
            .to_string_lossy()
            .to_string()
    }
}
pub fn probe_system_binding(
    binding: &Value,
    catalog: &BTreeMap<String, Value>,
) -> Result<Option<String>> {
    probe_system_binding_inner(binding, catalog, true)
}

pub(crate) fn probe_system_binding_unchecked(
    binding: &Value,
    catalog: &BTreeMap<String, Value>,
) -> Result<Option<String>> {
    probe_system_binding_inner(binding, catalog, false)
}

fn probe_system_binding_inner(
    binding: &Value,
    catalog: &BTreeMap<String, Value>,
    check_range: bool,
) -> Result<Option<String>> {
    let id = binding["instance_id"].as_str().unwrap_or("?");
    let owned_definition;
    let definition = if binding["definition"].is_object() {
        owned_definition = binding["definition"].clone();
        &owned_definition
    } else {
        catalog
            .get(binding["environment"].as_str().unwrap_or(""))
            .ok_or_else(|| XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!("{}: 介质缺少环境定义", id)))?
    };
    let original = definition["root"].as_str().unwrap_or("");
    let root = binding["target_root"]
        .as_str()
        .or(binding["root"].as_str())
        .unwrap_or("");
    if root.is_empty() || !Path::new(root).is_dir() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("{}: 系统环境根不存在 {}", id, root));
    }
    let mut bound = definition.clone();
    bound["root"] = json!(root);
    for field in ["files", "libraries", "commands"] {
        if let Some(items) = definition["probe"][field].as_array() {
            for item in items {
                let text = rooted_probe(item.as_str().unwrap_or(""), original, root);
                let found = match field {
                    "files" | "libraries" => Path::new(&text).exists(),
                    "commands" => std::process::Command::new("sh")
                        .arg("-c")
                        .arg("test -x \"$1\" || command -v \"$1\" >/dev/null")
                        .arg("xpn")
                        .arg(&text)
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false),
                    _ => false,
                };
                if !found {
                    return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("{}: 系统环境 {} 缺失 {}", id, field, text));
                }
            }
        }
    }
    if let Some(header) = definition["probe"]["header_symbols"].as_object() {
        let file = header["file"]
            .as_str()
            .ok_or_else(|| XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!("{}: header_symbols 缺少 file", id)))?;
        let file = rooted_probe(file, original, root);
        let text = std::fs::read_to_string(&file)
            .map_err(|e| XpkgError::io_categorized("E_INSTALL_FAILED", "install", &e, format!("{}: 无法读取头文件 {}: {}", id, file, e)))?;
        let symbols = header["symbols"]
            .as_array()
            .ok_or_else(|| XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!("{}: header_symbols 缺少 symbols", id)))?;
        for symbol in symbols.iter().filter_map(|symbol| symbol.as_str()) {
            if !text.contains(symbol) {
                return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("{}: 头文件 {} 缺少符号 {}", id, file, symbol));
            }
        }
    }
    let expected = binding["expected_version"].as_str().unwrap_or("");
    if definition["version_kind"] == "named" {
        if expected.contains(['<', '>', '^', '~']) {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("{}: named 环境不能使用版本范围", id));
        }
        return Ok(None);
    }
    let command = definition["probe"]["version_command"]
        .as_str()
        .ok_or_else(|| XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!("{}: semver 环境缺少 version_command", id)))?;
    let command = command.replace(original, root);
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(&command)
        .output()
        .map_err(|e| XpkgError::io_categorized("E_INSTALL_FAILED", "install", &e, format!("{}: 环境探测失败 {}", id, e)))?;
    if !output.status.success() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("{}: version_command 失败", id));
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detected = regex::Regex::new(r"(\d+(?:\.\d+)+)")
        .unwrap()
        .captures(&text)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
        .ok_or_else(|| XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!("{}: 无法提取环境版本 {:?}", id, text)))?;
    if check_range && !version_satisfies(&detected, expected) {
        let field = format!(
            "/environment_bindings/{}/detected_version",
            id.replace('~', "~0").replace('/', "~1")
        );
        return Err(crate::xpkg::coded_err(
            "E_BINDING_INVALID",
            "dependency",
            Some(&field),
            format!("{}: 环境版本不符 需要 {},实际 {}", id, expected, detected),
        ));
    }
    Ok(Some(detected))
}

pub(crate) fn check_target(entry: &IndexEntry, package: &Path) -> Result<()> {
    let Some(target) = &entry.target else {
        return Ok(());
    };
    let os_release = std::fs::read_to_string("/etc/os-release").unwrap_or_default();
    let os_id = os_release
        .lines()
        .find_map(|line| line.strip_prefix("ID="))
        .unwrap_or("")
        .trim_matches('"');
    let os_version = os_release
        .lines()
        .find_map(|line| line.strip_prefix("VERSION_ID="))
        .unwrap_or("")
        .trim_matches('"');
    let compatible_os = target.os.is_empty() || target.os == os_id;
    if !compatible_os {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
            "{}: 目标 OS 不符,需要 {},实际 {}",
            entry.name, target.os, os_id
        ));
    }
    if !target.os_version.is_empty() {
        let ok = std::process::Command::new("dpkg")
            .args(["--compare-versions", os_version, "ge", &target.os_version])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                "{}: OS 版本不符,需要 >= {},实际 {}",
                entry.name, target.os_version, os_version
            ));
        }
    }
    if target.arch != "all" && target.arch != host_arch() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("{}: 目标 arch 不符", entry.name));
    }
    let ldd_output = std::process::Command::new("ldd")
        .arg("--version")
        .output()
        .map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
    let ldd_text = format!(
        "{}{}",
        String::from_utf8_lossy(&ldd_output.stdout),
        String::from_utf8_lossy(&ldd_output.stderr)
    )
    .to_ascii_lowercase();
    let libc_matches = match target.libc.as_str() {
        "glibc" => ldd_text.contains("glibc") || ldd_text.contains("gnu libc"),
        "musl" => ldd_text.contains("musl"),
        _ => false,
    };
    if !libc_matches {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
            "{}: libc 家族不符,需要 {}",
            entry.name, target.libc
        ));
    }
    if !target.libc_min.as_deref().unwrap_or("").is_empty() {
        let actual = regex::Regex::new(r"(\d+\.\d+)")
            .unwrap()
            .captures(&ldd_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .unwrap_or("");
        let ok = std::process::Command::new("dpkg")
            .args([
                "--compare-versions",
                actual,
                "ge",
                target.libc_min.as_deref().unwrap(),
            ])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                "{}: libc 版本不符,需要 >= {},实际 {}",
                entry.name,
                target.libc_min.as_deref().unwrap(),
                actual
            ));
        }
    }
    if !target.loader.is_empty() && !Path::new(&target.loader).exists() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("{}: loader 不存在 {}", entry.name, target.loader));
    }
    let runtime = std::process::Command::new("ldconfig")
        .arg("-p")
        .output()
        .map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
    if !String::from_utf8_lossy(&runtime.stdout).contains("libstdc++.so.6") {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("{}: 缺少 C++ 运行时 libstdc++.so.6", entry.name));
    }
    if target.cpp_abi == "cxx98" {
        let hashes: Value = read_hashes_strict(package)?;
        for rel in hashes["files"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(rel, _)| rel)
        {
            let file = std::fs::File::open(package)
                .map_err(|e| XpkgError::io_categorized("E_INSTALL_FAILED", "install", &e, format!("无法读取 {}: {}", package.display(), e)))?;
            let mut archive =
                zip::ZipArchive::new(file).map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
            let mut member = archive
                .by_name(&format!("payload/{}", rel))
                .map_err(|_| XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!("包内缺少 payload/{}", rel)))?;
            let needle = b"__cxx11";
            let mut carry: Vec<u8> = Vec::new();
            let mut found = false;
            let mut buffer = [0u8; 1024 * 1024];
            loop {
                let count = std::io::Read::read(&mut member, &mut buffer)
                    .map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
                if count == 0 {
                    break;
                }
                let mut combined = carry;
                combined.extend_from_slice(&buffer[..count]);
                if combined
                    .windows(needle.len())
                    .any(|window| window == needle)
                {
                    found = true;
                    break;
                }
                let keep = needle.len().saturating_sub(1);
                let start = combined.len().saturating_sub(keep);
                carry = combined[start..].to_vec();
            }
            if found {
                return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                    "{}: {} 含 cxx11 符号,与 cxx98 约束冲突",
                    entry.name, rel
                ));
            }
        }
    }
    Ok(())
}

fn target_action<'a>(
    plan: &'a crate::deployment_plan::Plan,
    target: &str,
) -> Result<&'a crate::deployment_plan::Action> {
    let matches: Vec<&crate::deployment_plan::Action> = plan
        .actions
        .iter()
        .filter(|action| action.instance_id == target)
        .collect();
    match matches.as_slice() {
        [action] => Ok(action),
        [] => crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
            "计划中不存在目标实例 {}；可用实例: {}",
            target,
            plan.actions
                .iter()
                .map(|action| action.instance_id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
        _ => crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("计划中目标实例重复: {}", target)),
    }
}

fn action_identity_matches(
    left: &crate::deployment_plan::Action,
    right: &crate::deployment_plan::Action,
) -> bool {
    crate::deployment_plan::action_identity_matches(left, right)
}

fn action_matches_after_lock(
    left: &crate::deployment_plan::Action,
    right: &crate::deployment_plan::Action,
) -> bool {
    crate::deployment_plan::action_matches_policy(left, right, false)
}

fn action_target_matches(
    left: &crate::deployment_plan::Action,
    right: &crate::deployment_plan::Action,
) -> bool {
    crate::deployment_plan::action_target_matches(left, right)
}

fn verify_install_binding_fields(
    external: &crate::deployment_plan::Plan,
    derived: &crate::deployment_plan::Plan,
) -> Result<()> {
    if external.command != "install" || derived.command != "install" {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "install 只接受 install 计划".to_string());
    }
    crate::deployment_plan::compare_plan_metadata(external, derived).map_err(|error| {
        crate::xpkg::XpkgError::new_categorized(
            "E_APPLY_FAILED",
            "apply",
            format!("外部计划与派生结果不一致: {}", error),
        )
    })
}


/// PD-011 / MVP-014：单实例 install。
///
/// `--in` 是外部 plan，`--target` 是唯一执行实例，`--media` 只用于 TrustGate
/// 复验；install_root 只来自 plan，不接受 CLI 覆盖。
pub fn install_from_plan(plan_path: &Path, target: &str, media: &Path) -> Result<Value> {
    if target.trim().is_empty() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "--target 不能为空".to_string());
    }
    let external = crate::apply::load_plan_external(plan_path)?;
    if external.command != "install" {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("install 只接受 install 计划: {}", external.command));
    }
    if !Path::new(&external.install_root).is_absolute() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "计划 install_root 必须是绝对路径".to_string());
    }
    let target_action_external = target_action(&external, target)?;
    if target_action_external.action == "remove" {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "install 计划不得包含 remove action".to_string());
    }
    let root = PathBuf::from(&external.install_root);
    crate::pathguard::reject_root_install(&root)?;
    let db = StateDb::at(&root);
    let guard = crate::pathguard::PathGuard::new(&root)?;

    // TrustGate 必须先于状态目录、锁、recover 与任何 state 读取。
    let gate = crate::trustgate::TrustGate::from_env()?;
    let verified = gate.open(media)?;
    crate::apply::validate_plan_binding(&external, &verified)?;
    let overrides = crate::apply::strategy_overrides(&external);

    // 负责人决策 §2.2：开始处理 install_root 时先尝试获取进程级互斥锁；
    // 已有状态目录时在任何 state 读取之前获取，失败立即拒绝。
    let mut state_lock = None;
    let mut recovered = false;
    if db.dir.is_dir() {
        let (lock, pending) = crate::transaction::lock_recover(&db)?;
        state_lock = Some(lock);
        recovered = pending;
    }
    if state_lock.is_none() {
        // 新根预检（只读）：计划篡改/前置条件失败发生在创建 `.xpn` 之前。
        let preliminary = crate::deployment_plan::derive_install(
            &verified,
            &root,
            &db,
            &overrides,
        )?;
        target_action(&preliminary, target)?;
        crate::apply::verify_plan_matches(&external, &preliminary, true)?;
        crate::apply::validate_action_preconditions(target_action_external, &guard)?;
        db.ensure_dir()?;
        let (lock, pending) = crate::transaction::lock_recover(&db)?;
        state_lock = Some(lock);
        recovered = pending;
    }
    // 显式保持锁守卫到函数结束（所有执行路径均在持锁期间完成）。
    let _state_lock = state_lock;

    // 持锁后重新读取并验证最新状态，不沿用获锁前读取的过期状态。
    let state = db.load()?;
    let derived = crate::deployment_plan::derive_install(
        &verified,
        &root,
        &db,
        &overrides,
    )?;
    target_action(&derived, target)?;

    // D-UR-09：单实例 skip 不再无锁快速返回；统一走正式判定与轻量 no-op 档案。
    let state_unchanged = external.preconditions.state_revision == db.revision()?
        && external.preconditions.state_sha256 == db.state_sha256()?;
    if state_unchanged && !recovered {
        crate::apply::verify_plan_matches(&external, &derived, false)?;
        crate::apply::validate_plan_preconditions_after_lock(&derived, &guard, &root)?;
    } else {
        verify_install_binding_fields(&external, &derived)?;
        let derived_target_now = target_action(&derived, target)?;
        let matched = if derived_target_now.action == "skip" {
            action_target_matches(target_action_external, derived_target_now)
        } else {
            action_identity_matches(target_action_external, derived_target_now)
        };
        if !matched {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "目标 action 与可信派生结果不一致".to_string());
        }
    }
    let derived_target = target_action(&derived, target)?;
    if derived_target.action == "skip" {
        if !action_target_matches(target_action(&external, target)?, derived_target) {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "目标 action 身份与锁后重派生结果不一致".to_string());
        }
        // D-UR-09：文件/元数据/binding 任一变化都不得提前返回；由 execute_install
        // 统一判定轻量 no-op / binding-only / metadata-only / 文件恢复操作。
        let authorization = crate::rollback::InstallAuthorization::from_verified(&verified)?;
        authorization.enforce(&state)?;
    }
    verify_install_binding_fields(&external, &derived)?;
    if !recovered && state_unchanged {
        if !action_matches_after_lock(target_action(&external, target)?, derived_target) {
            return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "目标 action 与锁后重派生结果不一致".to_string());
        }
    } else if !(if derived_target.action == "skip" {
        action_target_matches(target_action(&external, target)?, derived_target)
    } else {
        action_identity_matches(target_action(&external, target)?, derived_target)
    }) {
        return crate::xpkg::err_categorized("E_APPLY_FAILED", "apply", "目标 action 身份与锁后重派生结果不一致".to_string());
    }

    let result =
        crate::apply::run_apply_verified_scoped(&derived, &verified, &db, target, true, false)?;
    let action = result["actions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|item| item["instance_id"] == target)
        .and_then(|item| item["action"].as_str())
        .unwrap_or(derived_target.action.as_str())
        .to_string();
    Ok(json!({
        "spec": SPEC_VERSION,
        "type": "install-result",
        "command": "install",
        "instance_id": target,
        "artifact": media.to_string_lossy(),
        "strategy": derived_target.strategy,
        "action": action,
        "revision": result["revision"],
        "external_effects": result["external_effects"],
    }))
}

pub fn install(opts: &InstallOptions) -> Result<Vec<PlanEntry>> {
    crate::pathguard::reject_root_install(opts.install_root)?;
    crate::xpkg::ensure_execution_time()?;
    // 统一 TrustGate 必须先于锁、recover、状态目录创建与任何受保护读取。
    let gate = crate::trustgate::TrustGate::from_env()?;
    let verified = if opts.media.is_file() {
        Some(gate.open(opts.media)?)
    } else if opts.media.is_dir() {
        // 目录输入同样先做只读容器识别，随后明确拒绝非 xpse 安装单位。
        let _ = gate.open(opts.media)?;
        None
    } else {
        None
    };
    if !opts.media.is_file() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "安装输入必须是 .xpse;media 目录请先执行 bundle".to_string());
    }
    let verified = verified.expect("file media was gated above");
    // MVP-OD-15：介质是信任根；显式传入的 profile 必须与契约绑定一致，
    // 不能静默忽略，否则用户会误以为换布局生效。
    if let Some(path) = opts.profile_path {
        crate::profile::Profile::load(Some(path))?;
        let contract = verified.require_contract()?;
        if crate::xpkg::sha256_file(path)? != contract.profile.sha256 {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", 
                "显式 profile 与介质 contract 绑定不一致；请使用契约内 profile 重新 bundle"
                    .to_string(),
            );
        }
    }

    let explicit_bundle_parent = if let Some(pointer) = opts.bundle_pointer {
        let value = if opts.only_check {
            crate::action::ensure_no_publications_for_path(pointer)?;
            crate::action::pointer(pointer)?
        } else {
            crate::action::pointer_with_recovery(pointer)?
        };
        let expected = value["output"]["sha256"].as_str().unwrap_or("");
        if expected.is_empty() || sha256_file(opts.media)? != expected {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "显式 bundle 指针与安装介质摘要不符".to_string());
        }
        value["operate_id"].as_str().map(str::to_string)
    } else {
        None
    };
    let embedded_bundle = verified.root().join("successful-bundle.json");
    let embedded_bundle_parent = if embedded_bundle.is_file() {
        let value = crate::json_io::read_strict_json_for(&embedded_bundle, "E_INSTALL_FAILED", "install")?;
        value["operate_id"].as_str().map(str::to_string)
    } else {
        None
    };
    let bundle_parent = explicit_bundle_parent.clone().or(embedded_bundle_parent);
    let db = StateDb::at(opts.install_root);
    if opts.only_check {
        let pending = crate::transaction::pending_operations(&db)?;
        if !pending.is_empty() {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                "存在未完成操作，不能执行只读安装检查: {}",
                pending.join(", ")
            ));
        }
    }
    // 负责人决策 §2.2：开始处理 install_root 时先尝试获取进程级互斥锁，
    // 获取失败立即拒绝；已有状态目录时在任何 state 读取/恢复之前获取。
    let mut state_lock: Option<crate::state::StateLock> = None;
    if !opts.only_check && db.dir.is_dir() {
        let (lock, _) = crate::transaction::lock_recover(&db)?;
        state_lock = Some(lock);
    }
    let mut preliminary = None;
    if !opts.only_check {
        // 目标兼容/前置项/依赖/环境绑定预检先于状态目录与 history。
        // 失败时不得产生任何安装副作用。
        if state_lock.is_none() {
            crate::ownership::validate_state_storage(&db)?;
        }
        let contract = verified.require_contract()?;
        let overrides = derivation_overrides(opts, contract)?;
        let plan =
            crate::deployment_plan::derive_install(&verified, opts.install_root, &db, &overrides)?;
        // 在创建 `.xpn` 之前验证观测前置条件；同一份计划随后用于执行与归档，
        // 保证 check/dry-run 与安装事务中的 plan.json 字节一致。
        let guard = crate::pathguard::PathGuard::new(opts.install_root)?;
        crate::apply::validate_plan_preconditions(&plan, &guard)?;
        preliminary = Some(plan);
    }
    if !opts.only_check && state_lock.is_none() {
        db.ensure_dir()?;
        let (lock, _) = crate::transaction::lock_recover(&db)?;
        state_lock = Some(lock);
        // 预检计划保留给 install_with_contract：其会重新读取 revision/state_sha
        // 判断是否仍匹配，并在持锁后重新验证前置条件；若其他进程已提交则重新派生。
    }
    let _state_lock = state_lock;
    if !opts.only_check {
        crate::ownership::validate_state_storage(&db)?;
    }
    // AD-001：4.0.0 只有带 contract 的单一路径。无 contract 介质在门禁处已被拒绝；
    // 这里再做一次显式断言，保证不存在 legacy 安装分支。
    verified.require_contract()?;
    install_with_contract(opts, &db, &verified, preliminary, bundle_parent.as_deref())
}

pub type PlanEntry = (String, String, String, String, String, String);

pub struct InstallOptions<'a> {
    pub media: &'a Path,
    pub strategy: Option<String>,
    pub overrides: BTreeMap<String, String>,
    pub install_root: &'a Path,
    pub only_check: bool,
    pub bundle_pointer: Option<&'a Path>,
    pub json_plan: bool,
    pub profile_path: Option<&'a Path>,
}

fn derivation_overrides(
    opts: &InstallOptions,
    contract: &crate::contract::Contract,
) -> Result<BTreeMap<String, String>> {
    let mut overrides = opts.overrides.clone();
    if let Some(strategy) = &opts.strategy {
        for package in &contract.packages {
            // 显式 --strategy_for（按实例或包名）优先于默认 --strategy。
            if !overrides.contains_key(&package.instance_id)
                && !overrides.contains_key(&package.name)
            {
                overrides.insert(package.instance_id.clone(), strategy.clone());
            }
        }
    }
    for name in overrides.keys() {
        if !contract
            .packages
            .iter()
            .any(|package| &package.instance_id == name || &package.name == name)
        {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                "--strategy_for 指定的实例不在介质安装计划中: {}",
                name
            ));
        }
    }
    Ok(overrides)
}

fn install_with_contract(
    opts: &InstallOptions,
    db: &StateDb,
    verified: &crate::trustgate::VerifiedMedia,
    preliminary: Option<crate::deployment_plan::Plan>,
    parent_operate_id: Option<&str>,
) -> Result<Vec<PlanEntry>> {
    let contract = verified.require_contract()?;
    let overrides = derivation_overrides(opts, contract)?;
    let mut preconditions_checked = false;
    let plan = match preliminary {
        Some(plan)
            if db.revision()? == plan.preconditions.state_revision
                && db.state_sha256()? == plan.preconditions.state_sha256 =>
        {
            // 安装前已在创建 `.xpn` 之前验证过前置条件。
            preconditions_checked = true;
            plan
        }
        _ => crate::deployment_plan::derive_install(verified, opts.install_root, db, &overrides)?,
    };
    if preconditions_checked {
        // 预检发生在创建 `.xpn` 之前；现在已取锁并 recover，重新观测除
        // install_root 元数据目录以外的全部目标，缩小预检到执行的窗口。
        let guard = crate::pathguard::PathGuard::new(opts.install_root)?;
        crate::apply::validate_plan_preconditions_after_lock(&plan, &guard, opts.install_root)?;
    }
    if !crate::log::machine() {
        for action in &plan.actions {
            crate::log::info(format!(
                "  {} {} as={}  {}",
                action.name,
                action.version,
                action.strategy,
                action_label_text(db, action)
            ));
        }
    }
    let entries = plan
        .actions
        .iter()
        .map(|action| {
            (
                action.instance_id.clone(),
                action.version.clone(),
                action.strategy.clone(),
                action_label_text(db, action),
                action.logical_prefix.clone(),
                action.physical_prefix.clone(),
            )
        })
        .collect::<Vec<_>>();
    if opts.only_check {
        // check 与 install 使用同一授权判定（只读，不取锁/不建目录）。
        let authorization = crate::rollback::InstallAuthorization::from_verified(verified)?;
        authorization.enforce(&db.load()?)?;
        if opts.json_plan {
            let value = serde_json::to_value(&plan).map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
            println!(
                "{}",
                serde_json::to_string_pretty(&value).map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?
            );
        }
        return Ok(entries);
    }
    let directory = db.dir.join("tmp");
    crate::atomic_fs::create_dir_all_synced(&directory)?;
    let path = directory.join(format!("plan-{}.json", crate::action::operation_id()?));
    let value = serde_json::to_value(&plan).map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
    crate::action::write_json_atomic(&path, &value)?;
    // install 已取锁并 recover；apply 只执行内存中的同一份 Plan，不再读盘。
    // 前置条件若已在创建 `.xpn` 之前验证，就不能再用当前（已被自身创建的目录
    // 改变过的）观测值重复校验。
    let result = crate::apply::run_apply_verified(
        &plan,
        verified,
        db,
        !preconditions_checked,
        parent_operate_id,
    );
    if let Err(error) = crate::atomic_fs::remove_file_synced(&path) {
        crate::info!("  警告: 清理临时计划文件失败: {}", error);
    }
    result?;
    Ok(entries)
}

fn action_label(action: &str) -> &'static str {
    match action {
        "install" => "安装",
        "upgrade" => "升级",
        "downgrade" => "降级",
        "reinstall" => "重装",
        "skip" => "跳过(相同)",
        _ => "未知",
    }
}

/// 重装原因：布局变化优先于本机文件缺失/变化，便于用户判断。
fn action_label_text(db: &StateDb, action: &crate::deployment_plan::Action) -> String {
    if action.action != "reinstall" {
        return action_label(&action.action).to_string();
    }
    let ledger = db
        .files_db(&action.instance_id)
        .unwrap_or_else(|_| json!({}));
    let prefix_changed = ledger["logical_prefix"]
        .as_str()
        .is_some_and(|prefix| prefix != action.logical_prefix);
    if prefix_changed {
        return "重装(布局变化)".to_string();
    }
    if crate::deployment_plan::plan_entry_drift_debug(db, action) {
        return "重装(本机文件缺失或变化)".to_string();
    }
    "重装".to_string()
}

fn strategy_backup_dir(db: &StateDb, name: &str) -> PathBuf {
    db.dir.join("strategy-backup").join(name)
}

fn backup_strategy_conffiles(db: &StateDb, name: &str, files: &Value) -> Result<()> {
    let backup = strategy_backup_dir(db, name);
    if backup.exists() {
        crate::atomic_fs::remove_dir_all_synced(&backup)?;
    }
    let root = PathBuf::from(files["root"].as_str().unwrap_or(""));
    let prefix = files["logical_prefix"]
        .as_str()
        .unwrap_or("")
        .trim_start_matches('/');
    for rel in files["conffiles"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(relative, _)| relative)
    {
        let source = root.join(prefix).join(rel);
        if source.is_file() {
            let target = backup.join(rel);
            crate::atomic_fs::create_dir_all_synced(target.parent().unwrap())?;
            crate::atomic_fs::copy_file_synced(&source, &target)?;
        }
    }
    Ok(())
}

pub(crate) fn restore_strategy_conffiles(db: &StateDb, name: &str, dest_root: &Path) -> Result<()> {
    // D-UR-04/05：用户修改的 conffile 不构成保留理由，策略切换后以新策略
    // 目标内容为准；旧策略备份只清理，不覆盖已写入的期望文件。
    let backup = strategy_backup_dir(db, name);
    if !backup.is_dir() {
        return Ok(());
    }
    let _ = dest_root;
    crate::atomic_fs::remove_dir_all_synced(&backup)?;
    Ok(())
}

#[derive(Clone)]
pub(crate) struct SharedPathBackup {
    path: PathBuf,
    kind: String,
    data: Option<Vec<u8>>,
    target: Option<String>,
    mode: u32,
    uid: u32,
    gid: u32,
}

/// OPT-S-001：deb 升级/卸载/策略切换会由 dpkg 直接删除旧包文件；若旧路径仍被
/// 其他活动实例拥有，先备份物理对象，dpkg 成功后再按原样恢复，避免破坏共享文件。
pub(crate) fn backup_shared_owned_paths(
    db: &StateDb,
    state: &State,
    instance_id: &str,
    ledger: &Value,
    skip_physical: &BTreeSet<String>,
) -> Result<Vec<SharedPathBackup>> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let root = PathBuf::from(ledger["root"].as_str().unwrap_or("/"));
    let prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
    let index = crate::ownership::load_or_rebuild(db, state)?;
    let mut backups = Vec::new();
    for relative in ledger["files"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, _)| key)
        .chain(ledger["links"].as_object().into_iter().flatten().map(|(key, _)| key))
    {
        let Ok(physical) = crate::profile::physical_path(&root, prefix, relative) else {
            continue;
        };
        let physical_text = physical.to_string_lossy().to_string();
        if skip_physical.contains(&physical_text) {
            continue;
        }
        if !crate::ownership::entry_owners(&index, &physical_text)
            .iter()
            .any(|owner| owner != instance_id)
        {
            continue;
        }
        match std::fs::symlink_metadata(&physical) {
            Ok(meta) if meta.file_type().is_symlink() => {
                let target = std::fs::read_link(&physical)
                    .map_err(|e| XpkgError::io_categorized("E_INSTALL_FAILED", "install", &e, format!("无法读取共享链接 {}: {}", physical.display(), e)))?
                    .to_string_lossy()
                    .to_string();
                backups.push(SharedPathBackup {
                    path: physical,
                    kind: "symlink".to_string(),
                    data: None,
                    target: Some(target),
                    mode: 0,
                    uid: 0,
                    gid: 0,
                });
            }
            Ok(meta) if meta.is_file() => {
                let data = std::fs::read(&physical)
                    .map_err(|e| XpkgError::io_categorized("E_INSTALL_FAILED", "install", &e, format!("无法备份共享文件 {}: {}", physical.display(), e)))?;
                backups.push(SharedPathBackup {
                    path: physical,
                    kind: "file".to_string(),
                    data: Some(data),
                    target: None,
                    mode: meta.permissions().mode() & 0o7777,
                    uid: meta.uid(),
                    gid: meta.gid(),
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!(
                    "无法观察共享路径 {}: {}",
                    physical.display(),
                    error
                )));
            }
        }
    }
    Ok(backups)
}

pub(crate) fn restore_shared_owned_paths(root: &Path, backups: &[SharedPathBackup]) -> Result<()> {
    for backup in backups {
        if crate::atomic_fs::path_exists_in_root(root, &backup.path).map_err(|error| {
            XpkgError::new_categorized(
                "E_INSTALL_FAILED",
                "install",
                format!("无法检查共享路径 {}: {}", backup.path.display(), error.message),
            )
        })? {
            continue;
        }
        if let Some(parent) = backup.path.parent() {
            crate::atomic_fs::create_dir_all_synced_in(root, parent).map_err(|error| {
                XpkgError::new_categorized(
                    "E_INSTALL_FAILED",
                    "install",
                    format!("无法恢复共享路径父目录 {}: {}", parent.display(), error.message),
                )
            })?;
        }
        if backup.kind == "symlink" {
            crate::atomic_fs::symlink_synced_in(
                root,
                &backup.path,
                backup.target.as_deref().unwrap_or(""),
            )
            .map_err(|error| {
                XpkgError::new_categorized(
                    "E_INSTALL_FAILED",
                    "install",
                    format!("无法恢复共享链接 {}: {}", backup.path.display(), error.message),
                )
            })?;
        } else {
            crate::atomic_fs::write_file_synced_in(
                root,
                &backup.path,
                backup.data.as_deref().unwrap_or(&[]),
            )
            .map_err(|error| {
                XpkgError::new_categorized(
                    "E_INSTALL_FAILED",
                    "install",
                    format!("无法恢复共享文件 {}: {}", backup.path.display(), error.message),
                )
            })?;
            crate::atomic_fs::set_meta_in(
                root,
                &backup.path,
                backup.mode,
                backup.uid,
                backup.gid,
                None,
            )
            .map_err(|error| {
                XpkgError::new_categorized(
                    "E_INSTALL_FAILED",
                    "install",
                    format!("无法恢复共享文件权限/属主 {}: {}", backup.path.display(), error.message),
                )
            })?;
        }
    }
    Ok(())
}

/// OPT-S-004：db 写入前对旧包 ledger/归档/dpkg 记录的全部删除面做路径 guard。
pub(crate) fn guard_old_deb_write_paths(
    db: &StateDb,
    ledger: &Value,
    instance_id: &str,
    root: &Path,
    guard: &crate::pathguard::PathGuard,
) -> Result<()> {
    let old_root = PathBuf::from(
        ledger["root"]
            .as_str()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| root.to_str().unwrap_or("/")),
    );
    let old_prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
    let mut guarded: BTreeSet<String> = BTreeSet::new();
    for relative in ledger["files"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(key, _)| key)
        .chain(ledger["links"].as_object().into_iter().flatten().map(|(key, _)| key))
        .chain(
            ledger["conffiles"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(key, _)| key),
        )
    {
        let physical = crate::profile::physical_path(&old_root, old_prefix, relative)?;
        let text = physical.to_string_lossy().to_string();
        if guarded.insert(text.clone()) {
            guard.check_removal(&text)?;
        }
    }
    for directory in ledger["directories"].as_array().into_iter().flatten() {
        let relative = directory["path"].as_str().unwrap_or("/");
        if relative.is_empty() || relative == "/" {
            continue;
        }
        let physical = crate::profile::physical_path(&old_root, old_prefix, relative)?;
        let text = physical.to_string_lossy().to_string();
        if guarded.insert(text.clone()) {
            guard.check_removal(&text)?;
            guard.check_directory(&text)?;
        }
    }
    if ledger["manager"].as_str() == Some("deb") {
        let deb_name = ledger["deb_name"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| crate::deb::deb_name_for_instance(instance_id));
        if let Some(status) = crate::deb::query_deb_status(&deb_name, root)? {
            if status.is_installed() {
                for path in crate::deb::list_deb_paths(&deb_name, root)? {
                    if path == root || path == root.join(".") || path == old_root || path == old_root.join(".") {
                        continue;
                    }
                    let text = path.to_string_lossy().to_string();
                    if guarded.insert(text.clone()) {
                        guard.check_removal(&text)?;
                    }
                }
            }
        }
        let cached = db.deb_path(instance_id)?;
        if cached.is_file() {
            for path in crate::deb::list_deb_archive_paths(&cached, root)? {
                if path == root || path == root.join(".") || path == old_root || path == old_root.join(".") {
                    continue;
                }
                let text = path.to_string_lossy().to_string();
                if guarded.insert(text.clone()) {
                    guard.check_removal(&text)?;
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn strategy_switch(
    db: &StateDb,
    state: &mut State,
    name: &str,
    new_strategy: &str,
) -> Result<()> {
    let info = match state.packages.get(name) {
        Some(i) if i.strategy != new_strategy => i.clone(),
        _ => return Ok(()),
    };
    crate::info!(
        "  策略切换: {} {} → {}(先卸载旧策略)",
        name,
        info.strategy,
        new_strategy
    );
    let ledger = db.require_files_db(name)?;
    if ledger["root"].as_str().unwrap_or("").is_empty() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("文件账缺少有效安装根: {}", name));
    }
    if info.strategy != ledger["manager"].as_str().unwrap_or("") {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("文件账管理器与安装策略不符: {}", name));
    }
    if info.strategy == "tar" {
        let fdb = ledger.clone();
        backup_strategy_conffiles(db, name, &fdb)?;
        let root = PathBuf::from(fdb["root"].as_str().unwrap_or("/"));
        let prefix = fdb["logical_prefix"]
            .as_str()
            .unwrap_or("")
            .trim_start_matches('/');
        let guard = crate::pathguard::PathGuard::new(&root)?;
        let ownership_index = crate::ownership::load_or_rebuild(db, state)?;
        for rel in fdb["files"]
            .as_object()
            .into_iter()
            .flatten()
            .chain(fdb["links"].as_object().into_iter().flatten())
            .map(|(r, _)| r)
        {
            let physical = guard.check_removal(&root.join(prefix).join(rel).to_string_lossy())?;
            let physical_text = physical.to_string_lossy().to_string();
            // 共享文件仍被其他活动实例拥有时不得删除物理对象。
            if crate::ownership::entry_owners(&ownership_index, &physical_text)
                .iter()
                .any(|owner| owner != name)
            {
                continue;
            }
            crate::atomic_fs::remove_file_synced_in(&root, &physical)?;
        }
        crate::atomic_fs::remove_dir_all_synced(&db.hook_dir(&root.join(prefix), name)?)?;
        crate::persistence::remove_ledger(db, name)?;
    } else {
        let fdb = ledger;
        let root = PathBuf::from(fdb["root"].as_str().unwrap_or("/"));
        let prefix = fdb["logical_prefix"]
            .as_str()
            .unwrap_or("")
            .trim_start_matches('/');
        // OPT-S-004：deb 策略切换在 dpkg 卸载前先对旧 ledger/归档路径写前 guard。
        let guard = crate::pathguard::PathGuard::new(&root)?;
        guard_old_deb_write_paths(db, &fdb, name, &root, &guard)?;
        backup_strategy_conffiles(db, name, &fdb)?;
        let backups = backup_shared_owned_paths(db, state, name, &fdb, &BTreeSet::new())?;
        crate::deb::remove_deb(&managed_deb_name(name, &fdb), true, &root, false)?;
        crate::atomic_fs::sync_filesystem(&root)?;
        restore_shared_owned_paths(&root, &backups)?;
        crate::atomic_fs::remove_dir_all_synced(&db.deb_hook_dir(&root.join(prefix), name)?)?;
        crate::persistence::remove_ledger(db, name)?;
    }
    state.packages.remove(name);
    crate::persistence::save_state(db, state)?;
    Ok(())
}

// ---------- 卸载 ----------

#[derive(Debug, Default, Clone)]
pub struct RemoveOutcome {
    pub removed: Vec<String>,
    pub kept: Vec<String>,
    pub external_effects: Vec<Value>,
}

pub(crate) struct RemoveOwnerContext {
    other_files: BTreeSet<String>,
    other_dirs: BTreeSet<String>,
}

/// 重新计算所有实例的 broken 状态：依赖恢复后必须清除 sticky broken。
pub(crate) fn recompute_broken(state: &mut State) {
    let statuses: BTreeMap<String, bool> = state
        .packages
        .iter()
        .map(|(id, info)| {
            let broken = info.dependencies.keys().any(|dependency| {
                if dependency.starts_with("system:") || dependency.contains("/system:") {
                    // O0-05：system 依赖的绑定缺失同样构成 broken。
                    return !state.environment_bindings.contains_key(dependency);
                }
                match state.packages.get(dependency) {
                    None => true,
                    Some(target) => target.status == Some(crate::state::PackageStatus::Broken),
                }
            });
            (id.clone(), broken)
        })
        .collect();
    for (id, broken) in statuses {
        if let Some(info) = state.packages.get_mut(&id) {
            if broken {
                info.status = Some(crate::state::PackageStatus::Broken);
            } else if info.status == Some(crate::state::PackageStatus::Broken) {
                info.status = Some(crate::state::PackageStatus::Installed);
            }
        }
    }
}

pub(crate) fn remove_owner_context(
    db: &StateDb,
    state: &State,
    targets: &BTreeSet<String>,
) -> Result<RemoveOwnerContext> {
    let mut other_files = BTreeSet::new();
    let mut other_dirs = BTreeSet::new();
    for (other, _) in state
        .packages
        .iter()
        .filter(|(id, _)| !targets.contains(*id))
    {
        let ledger = db.files_db(other)?;
        let prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
        for relative in ledger["files"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, _)| key)
            .chain(
                ledger["links"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(key, _)| key),
            )
        {
            let physical = crate::profile::physical_path(db.install_root(), prefix, relative)?;
            other_files.insert(physical.to_string_lossy().to_string());
        }
        for directory in ledger["directories"].as_array().into_iter().flatten() {
            let relative = directory["path"].as_str().unwrap_or("/");
            let physical = if relative == "/" {
                crate::profile::physical_prefix(db.install_root(), prefix)
            } else {
                crate::profile::physical_path(db.install_root(), prefix, relative)
            };
            if let Ok(path) = physical {
                other_dirs.insert(path.to_string_lossy().to_string());
            }
        }
    }
    Ok(RemoveOwnerContext {
        other_files,
        other_dirs,
    })
}

pub(crate) fn classify_remove_instance(
    db: &StateDb,
    install_root: &Path,
    instance_id: &str,
    purge_conffiles: bool,
    context: &RemoveOwnerContext,
) -> Result<(Vec<PathBuf>, Vec<PathBuf>, Vec<PathBuf>)> {
    let ledger = db.require_files_db(instance_id)?;
    let state = db.load()?;
    let index = crate::ownership::load_or_rebuild(db, &state)?;
    let guard = crate::pathguard::PathGuard::new(install_root)?;
    let prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
    let conffiles: BTreeSet<String> = ledger["conffiles"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(path, _)| path.clone())
        .collect();
    let mut removed = Vec::new();
    let mut kept = Vec::new();
    let mut directories = Vec::new();

    for (relative, _meta) in ledger["files"].as_object().into_iter().flatten() {
        let physical = crate::profile::physical_path(install_root, prefix, relative)?;
        let physical = guard.check_removal(&physical.to_string_lossy())?;
        let physical_text = physical.to_string_lossy().to_string();
        if let Some(entry) = crate::ownership::entry(&index, &physical_text) {
            let owners = crate::ownership::entry_owners(&index, &physical_text);
            if !owners.iter().any(|owner| owner == instance_id) {
                // superseded：该路径已由其他包覆盖，旧包 remove 不触碰当前文件。
                continue;
            }
            if owners.len() > 1
                || context.other_files.contains(&physical_text)
                || context.other_dirs.contains(&physical_text)
            {
                // D-UR-07：其他仍安装实例的账本也声明该路径时保留并由剩余
                // owner 的目标类型/内容恢复（含文件↔目录类型替换）。
                kept.push(physical);
                continue;
            }
            let _ = entry;
        } else if context.other_files.contains(&physical_text)
            || context.other_dirs.contains(&physical_text)
        {
            kept.push(physical);
            continue;
        }
        match std::fs::symlink_metadata(&physical) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("无法检查 {}: {}", physical_text, error)),
            Ok(observed) if observed.file_type().is_symlink() => {
                return crate::xpkg::err_categorized_fail_closed("E_INSTALL_FAILED", "install", format!("目标类型变化（文件→链接）: {}", physical_text))
            }
            Ok(observed) if observed.is_dir() => {
                return crate::xpkg::err_categorized_fail_closed("E_INSTALL_FAILED", "install", format!("目标类型变化（文件→目录）: {}", physical_text))
            }
            Ok(_) => {}
        }
        let is_conffile = conffiles.contains(relative);
        if is_conffile {
            if purge_conffiles {
                removed.push(physical);
            } else {
                kept.push(physical);
            }
        } else {
            // IOD-007-R1：受管普通文件内容被外部修改不阻止 remove 删除；
            // 权限/owner 漂移也不阻止删除（IOD-007-R5）。
            removed.push(physical);
        }
    }

    // deb ledger 的 files 为空；dpkg 保留的 conffile 必须进入 kept 清单。
    if ledger["manager"].as_str() == Some("deb") && !purge_conffiles {
        for relative in ledger["conffiles"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, _)| key)
        {
            let physical = crate::profile::physical_path(install_root, prefix, relative)?;
            let physical = guard.check_removal(&physical.to_string_lossy())?;
            if std::fs::symlink_metadata(&physical).is_ok() {
                kept.push(physical);
            }
        }
    }

    for (relative, target) in ledger["links"].as_object().into_iter().flatten() {
        let physical = crate::profile::physical_path(install_root, prefix, relative)?;
        let physical = guard.check_removal(&physical.to_string_lossy())?;
        let physical_text = physical.to_string_lossy().to_string();
        if let Some(_entry) = crate::ownership::entry(&index, &physical_text) {
            let owners = crate::ownership::entry_owners(&index, &physical_text);
            if !owners.iter().any(|owner| owner == instance_id) {
                continue;
            }
            if owners.len() > 1
                || context.other_files.contains(&physical_text)
                || context.other_dirs.contains(&physical_text)
            {
                kept.push(physical);
                continue;
            }
        } else if context.other_files.contains(&physical_text)
            || context.other_dirs.contains(&physical_text)
        {
            kept.push(physical);
            continue;
        }
        match std::fs::symlink_metadata(&physical) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("无法检查 {}: {}", physical_text, error)),
            Ok(observed) if !observed.file_type().is_symlink() => {
                return crate::xpkg::err_categorized_fail_closed("E_INSTALL_FAILED", "install", format!("目标类型变化（链接→非链接）: {}", physical_text))
            }
            Ok(_) => {}
        }
        let actual = std::fs::read_link(&physical)
            .map_err(|e| XpkgError::io_categorized("E_INSTALL_FAILED", "install", &e, format!("无法读取链接 {}: {}", physical_text, e)))?
            .to_string_lossy()
            .to_string();
        if target.as_str() != Some(actual.as_str()) {
            kept.push(physical);
        } else {
            removed.push(physical);
        }
    }

    for directory in ledger["directories"].as_array().into_iter().flatten() {
        let relative = directory["path"].as_str().unwrap_or("/");
        if relative == "/" {
            continue;
        }
        let physical = crate::profile::physical_path(install_root, prefix, relative)?;
        let physical = guard.check_directory(&physical.to_string_lossy())?;
        let physical_text = physical.to_string_lossy().to_string();
        if let Some(_entry) = crate::ownership::entry(&index, &physical_text) {
            let owners = crate::ownership::entry_owners(&index, &physical_text);
            if !owners.iter().any(|owner| owner == instance_id) {
                continue;
            }
            if owners.len() > 1
                || context.other_dirs.contains(&physical_text)
                || context.other_files.contains(&physical_text)
            {
                kept.push(physical);
                continue;
            }
            if crate::ownership::is_external_dir(db, &physical_text)? {
                continue;
            }
        } else if context.other_dirs.contains(&physical_text)
            || context.other_files.contains(&physical_text)
        {
            kept.push(physical);
            continue;
        } else if crate::ownership::is_external_dir(db, &physical_text)? {
            continue;
        }
        if physical.is_dir() {
            directories.push(physical);
        }
    }
    directories.sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    Ok((removed, kept, directories))
}


struct RemovePlan {
    state: State,
    targets: BTreeSet<String>,
    ordered: Vec<String>,
}

/// apply 侧从计划 target 重新派生目标闭包；只接受显式 target。
pub(crate) fn remove_target_set(db: &StateDb, name: &str) -> Result<BTreeSet<String>> {
    Ok(remove_plan_set(db, name, true)?.targets)
}

fn remove_plan_set(db: &StateDb, name: &str, force: bool) -> Result<RemovePlan> {
    let state = db.load()?;
    if !force {
        state.validate_dependency_references()?;
    }
    let target = if state.packages.contains_key(name) {
        name.to_string()
    } else {
        let matches: Vec<_> = state
            .packages
            .iter()
            .filter(|(_, info)| info.name == name)
            .map(|(id, _)| id.clone())
            .collect();
        if matches.len() != 1 {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                "包名 {} 对应 {} 个实例;请使用完整 instance_id",
                name,
                matches.len()
            ));
        }
        matches[0].clone()
    };
    // IOD-006-R5 / IOD-010：remove 集合 = 目标 + 不再被任何剩余已安装实例
    // 引用的独占私有依赖闭包；同 scope 但无引用关系的实例必须保留。
    let mut targets: BTreeSet<String> = BTreeSet::from([target.clone()]);
    loop {
        let mut additions = Vec::new();
        for id in &targets {
            let Some(info) = state.packages.get(id) else {
                continue;
            };
            for dependency in info.dependencies.keys() {
                if targets.contains(dependency)
                    || dependency.starts_with("system:")
                    || dependency.contains("/system:")
                    || !state.packages.contains_key(dependency)
                {
                    continue;
                }
                // 仅“私有依赖”（带 scope 的依赖实例）进入独占闭包；普通
                // 全局包依赖不随目标自动卸载，避免误删独立安装的包。
                if crate::xpkg::instance_scope(dependency).is_none() {
                    continue;
                }
                let external_dependents = state.packages.iter().any(|(other, other_info)| {
                    !targets.contains(other)
                        && other_info.dependencies.keys().any(|dep| dep == dependency)
                });
                if !external_dependents {
                    additions.push(dependency.clone());
                }
            }
        }
        additions.sort();
        additions.dedup();
        if additions.is_empty() {
            break;
        }
        for addition in additions {
            targets.insert(addition);
        }
    }
    if !force {
        let dependents: Vec<_> = state
            .packages
            .iter()
            .filter(|(id, info)| {
                !targets.contains(*id) && info.dependencies.keys().any(|dep| targets.contains(dep))
            })
            .map(|(id, _)| id.clone())
            .collect();
        if !dependents.is_empty() {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                "无法卸载 {}:仍有实例依赖此闭包: {}",
                target,
                dependents.join(", ")
            ));
        }
    }
    for id in &targets {
        db.require_files_db(id)?;
    }
    let mut ordered = Vec::new();
    fn visit(
        id: &str,
        state: &State,
        targets: &BTreeSet<String>,
        seen: &mut BTreeSet<String>,
        ordered: &mut Vec<String>,
    ) {
        if !seen.insert(id.to_string()) {
            return;
        }
        for dep in state.packages[id]
            .dependencies
            .keys()
            .filter(|dep| targets.contains(*dep))
        {
            visit(dep, state, targets, seen, ordered);
        }
        ordered.push(id.to_string());
    }
    let mut seen = BTreeSet::new();
    for id in &targets {
        visit(id, &state, &targets, &mut seen, &mut ordered);
    }
    Ok(RemovePlan {
        state,
        targets,
        ordered,
    })
}


pub fn plan_remove(
    install_root: &Path,
    name: &str,
    force: bool,
    purge_conffiles: bool,
) -> Result<Value> {
    crate::pathguard::reject_root_install(install_root)?;
    let db = StateDb::at(install_root);
    db.consistent_read(|| {
        crate::ownership::validate_state_storage(&db)?;
        let pending = transaction::pending_operations(&db)?;
        if !pending.is_empty() {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                "存在未完成操作，不能生成卸载计划: {}",
                pending.join(", ")
            ));
        }
        let plan = remove_plan_set(&db, name, force)?;
        // dry-run 必须输出合法的 plan.v4：删除集在 action.remove，保留集在
        // conffiles/keep，不得在 plan 顶层附加 removed/kept（M4-REV-M6）。
        let derived = crate::deployment_plan::build_remove_for(
            install_root,
            &db,
            Some(&plan.targets),
            purge_conffiles,
            Some(name),
        )?;
        serde_json::to_value(derived)
            .map_err(|error| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &error))
    })
}

/// remove 的审计身份：沿被删实例最近一次安装 operation 继承签名信封。
pub(crate) fn inherited_media_signature(
    db: &StateDb,
    state: &crate::state::State,
    ids: &[String],
) -> Option<Value> {
    for id in ids {
        let Some(operation_id) = state
            .packages
            .get(id)
            .and_then(|info| info.operation_id.as_deref())
        else {
            continue;
        };
        let path = db
            .dir
            .join("operations")
            .join(operation_id)
            .join("operation.json");
        let Ok(operation) = crate::action::read_json(&path) else {
            continue;
        };
        if operation["signature"].as_object().is_some_and(|signature| {
            signature.get("status").and_then(Value::as_str) == Some("verified")
                && signature.get("media_sha256").and_then(Value::as_str).is_some()
                && signature.get("key_id").and_then(Value::as_str).is_some()
        }) {
            return Some(operation["signature"].clone());
        }
    }
    None
}

pub fn remove_with_history(
    db: &StateDb,
    install_root: &Path,
    name: &str,
    force: bool,
    purge_conffiles: bool,
    command: Option<&Value>,
) -> Result<RemoveOutcome> {
    crate::xpkg::ensure_execution_time()?;
    let RemovePlan {
        state,
        targets,
        ordered,
    } = remove_plan_set(db, name, force)?;
    // 先对所有目标实例做无副作用分类；任一不安全对象都在第一次删除前拒绝。
    let context = remove_owner_context(db, &state, &targets)?;
    let mut classifications = BTreeMap::new();
    for id in &ordered {
        let (removed, kept, directories) =
            classify_remove_instance(db, install_root, id, purge_conffiles, &context)?;
        classifications.insert(
            id.clone(),
            crate::transition::RemoveClassification {
                removed: removed
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
                kept: kept
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
                directories: directories
                    .iter()
                    .map(|path| path.to_string_lossy().to_string())
                    .collect(),
            },
        );
    }
    let plan = crate::deployment_plan::build_remove_for(
        install_root,
        db,
        Some(&targets),
        purge_conffiles,
        Some(name),
    )?;
    let signature = inherited_media_signature(db, &state, &ordered);
    let outcome = crate::transition::execute_remove_transition(
        db,
        crate::transition::RemoveExecutionInput {
            plan,
            state,
            targets,
            ordered: ordered.clone(),
            classifications,
            purge_conffiles,
            force,
            caller: crate::transition::RemoveCaller::Cli,
            command: command.cloned(),
            signature,
        },
    )?;
    if !outcome.kept.is_empty() {
        crate::info!(
            "  保留 {} 个被修改或共享的对象（不静默删除）:",
            outcome.kept.len()
        );
        for path in &outcome.kept {
            crate::info!("    {}", path);
        }
    }
    Ok(RemoveOutcome {
        removed: outcome.removed,
        kept: outcome.kept,
        external_effects: outcome.external_effects,
    })
}

// ---------- list / show ----------

pub(crate) fn project_pkg_info(db: &StateDb, instance_id: &str, info: &PkgInfo) -> Result<Value> {
    // D07：查询只输出 State 中严格存在的真实事实，不提供 legacy/全零/epo
    // 默认值、包名回退、默认 broken 或借用 Ledger 摘要。非法 Ledger 同样拒绝。
    let value = serde_json::to_value(info).map_err(|e| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &e))?;
    let _ledger = db.require_files_db(instance_id)?;
    for field in [
        "source_id",
        "build_config_hash",
        "sha256",
        "package_file",
        "installed_at",
        "status",
        "operation_id",
        "ledger_sha256",
    ] {
        if value[field]
            .as_str()
            .is_none_or(|text| text.is_empty())
        {
            return Err(crate::xpkg::coded_err(
                "E_STATE_FIELD_INVALID",
                "state",
                Some(&format!("/packages/{}/{}", instance_id, field)),
                format!("实例 {} 的必填字段 {} 缺失或为空", instance_id, field),
            ));
        }
    }
    Ok(value)
}

pub fn run_list(install_root: &Path, json_output: bool) -> Result<()> {
    let db = StateDb::at(install_root);
    let (pending, state, packages, environment_bindings, revision) = db.consistent_read(|| {
        let pending = transaction::pending_operations(&db)?;
        if pending.is_empty() {
            crate::ownership::validate_state_storage(&db)?;
        }
        let state = db.load()?;
        let mut packages = Vec::new();
        if json_output {
            for (name, info) in &state.packages {
                packages.push(project_pkg_info(&db, name, info)?);
            }
        }
        let environment_bindings: Vec<Value> =
            state.environment_bindings.values().cloned().collect();
        let revision = db.revision()?;
        Ok((pending, state, packages, environment_bindings, revision))
    })?;
    if !pending.is_empty() {
        eprintln!(
            "  警告:存在未完成操作(需恢复/状态未定): {}",
            pending.join(", ")
        );
    }
    if json_output {
        let mut value = json!({
            "spec": SPEC_VERSION,
            "type": "installed-list",
            "command": "list",
            "install_root": db.install_root().to_string_lossy(),
            "revision": revision,
            "baseline": state.baseline,
            "packages": packages,
            "environment_bindings": environment_bindings,
            "pending_operations": pending,
        });
        if let Some(release) = &state.release {
            value["release"] = release.clone();
        }
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
        return Ok(());
    }
    match &state.release {
        Some(r) => crate::info!(
            "基线: {} {} ({})",
            r["name"].as_str().unwrap_or("?"),
            r["version"].as_str().unwrap_or("?"),
            r["codename"].as_str().unwrap_or("?")
        ),
        None => crate::info!("基线: (无,未记录基线)"),
    }
    for (name, info) in &state.packages {
        let mark = deviation(&state, name, &info.version)
            .map(|d| format!("  [偏离: {}]", d))
            .unwrap_or_default();
        crate::info!("  {} {} as={}{}", name, info.version, info.strategy, mark);
    }
    for (id, version) in &state.baseline {
        if !state.packages.contains_key(id) {
            crate::info!("  {} {} [基线中缺失]", id, version);
        }
    }
    for (id, binding) in &state.environment_bindings {
        crate::info!(
            "  {} environment={} root={}",
            id,
            binding["environment"].as_str().unwrap_or("?"),
            binding["target_root"]
                .as_str()
                .or(binding["root"].as_str())
                .unwrap_or("?")
        );
    }
    Ok(())
}

pub fn run_show(install_root: &Path, name: &str, json_output: bool) -> Result<()> {
    let db = StateDb::at(install_root);
    let (pending, state, resolved_name, info, fdb, dependents, json_value) =
        db.consistent_read(|| {
            let pending = transaction::pending_operations(&db)?;
            if pending.is_empty() {
                crate::ownership::validate_state_storage(&db)?;
            }
            let state = db.load()?;
            let resolved_name = if state.packages.contains_key(name) {
                name.to_string()
            } else {
                let matches: Vec<_> = state
                    .packages
                    .iter()
                    .filter(|(_, info)| info.name == name)
                    .map(|(id, _)| id.clone())
                    .collect();
                if matches.len() != 1 {
                    return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                        "包名 {} 对应 {} 个实例;请使用完整 instance_id",
                        name,
                        matches.len()
                    ));
                }
                matches[0].clone()
            };
            let info = state
                .packages
                .get(&resolved_name)
                .ok_or_else(|| XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!("未安装: {}", resolved_name)))?
                .clone();
            let fdb = db.require_files_db(&resolved_name)?;
            if fdb["root"].as_str().unwrap_or("").is_empty() {
                return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("文件账缺少有效安装根: {}", resolved_name));
            }
            if info.strategy != fdb["manager"].as_str().unwrap_or("") {
                return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("文件账管理器与安装策略不符: {}", resolved_name));
            }
            let dependents: Vec<String> = state
                .packages
                .iter()
                .filter(|(n, i)| {
                    n.as_str() != resolved_name.as_str()
                        && i.dependencies.keys().any(|dependency| dependency == &resolved_name)
                })
                .map(|(n, _)| n.clone())
                .collect();
            let json_value = if json_output {
                let mut value = project_pkg_info(&db, &resolved_name, &info)?;
                value["spec"] = json!(SPEC_VERSION);
                value["type"] = json!("installed-instance");
                value["instance_id"] = json!(resolved_name);
                value["ledger"] = fdb.clone();
                value["reverse_dependencies"] = json!(dependents);
                let root = PathBuf::from(fdb["root"].as_str().unwrap_or("/"));
                let prefix = fdb["logical_prefix"].as_str().unwrap_or("/");
                let mut files: Vec<String> = fdb["files"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(relative, _)| {
                        root.join(prefix.trim_start_matches('/'))
                            .join(relative)
                            .to_string_lossy()
                            .to_string()
                    })
                    .chain(
                        fdb["links"]
                            .as_object()
                            .into_iter()
                            .flatten()
                            .map(|(relative, _)| {
                                root.join(prefix.trim_start_matches('/'))
                                    .join(relative)
                                    .to_string_lossy()
                                    .to_string()
                            }),
                    )
                    .collect();
                files.sort();
                value["files"] = json!(files);
                if info.strategy == "deb" {
                    value["deb"] = json!({"name": managed_deb_name(&resolved_name, &fdb)});
                }
                Some(value)
            } else {
                None
            };
            Ok((pending, state, resolved_name, info, fdb, dependents, json_value))
        })?;
    if !pending.is_empty() {
        eprintln!(
            "  警告:存在未完成操作(需恢复/状态未定): {}",
            pending.join(", ")
        );
    }
    let name = resolved_name.as_str();
    if let Some(value) = json_value {
        println!("{}", serde_json::to_string_pretty(&value).unwrap());
        return Ok(());
    }
    crate::info!("包名:     {}", name);
    crate::info!("版本:     {}", info.version);
    crate::info!("策略:     {}", info.strategy);
    crate::info!("安装时间: {}", info.installed_at.as_deref().unwrap_or("-"));
    crate::info!(
        "安装前缀: {}",
        fdb["logical_prefix"].as_str().unwrap_or("-")
    );
    crate::info!("安装根:   {}", fdb["root"].as_str().unwrap_or("-"));
    crate::info!("状态:     {}", info.status.map(crate::state::PackageStatus::as_str).unwrap_or("-"));
    if let Some(r) = &state.release {
        crate::info!(
            "基线:     {} {}",
            r["name"].as_str().unwrap_or(""),
            r["version"].as_str().unwrap_or("")
        );
    }
    crate::info!("依赖({}):", info.dependencies.len());
    for (target, dependency) in &info.dependencies {
        crate::info!("  {} {} -> {}", dependency.name, dependency.range, target);
    }
    crate::info!("被依赖({}):", dependents.len());
    for d in dependents {
        crate::info!("  {}", d);
    }
    let files: Vec<String> = fdb["files"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(r, _)| r.clone())
        .collect();
    crate::info!("文件({},tar):", files.len());
    for f in files.iter().take(20) {
        crate::info!(
            "  {}/{}",
            fdb["logical_prefix"]
                .as_str()
                .unwrap_or("")
                .trim_end_matches('/'),
            f
        );
    }
    if files.len() > 20 {
        crate::info!("  ... 共 {} 个", files.len());
    }
    if info.strategy == "deb" {
        let root = PathBuf::from(fdb["root"].as_str().unwrap_or("/"));
        let deb_files = crate::deb::list_deb_files(&managed_deb_name(name, &fdb), &root)?;
        crate::info!("文件({},dpkg):", deb_files.len());
        for path in deb_files.iter().take(20) {
            crate::info!("  {}", path.display());
        }
        if deb_files.len() > 20 {
            crate::info!("  ... 共 {} 个", deb_files.len());
        }
    }
    Ok(())
}

// ---------- check --installed ----------

fn mode_of(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::PermissionsExt;
    (meta.permissions().mode() & 0o7777) as u64
}

fn integrity_item(
    instance: &str,
    path: &str,
    kind: &str,
    expected: Value,
    actual: Value,
    status: &str,
) -> Value {
    json!({
        "instance": instance,
        "path": path,
        "kind": kind,
        "expected": expected,
        "actual": actual,
        "status": status,
    })
}

pub(crate) fn integrity_report(
    install_root: &Path,
    state_override: Option<&State>,
    scope: Option<&BTreeSet<String>>,
    allow_pending: bool,
    json_output: bool,
) -> Result<Value> {
    let db = StateDb::at(install_root);
    if !install_root.is_dir() {
        let report = json!({
            "spec": SPEC_VERSION,
            "type": "integrity-report",
            "install_root": install_root.to_string_lossy(),
            "revision": 0,
            "items": [],
            "summary": {
                "status": "unavailable",
                "total": 0,
                "ok": 0,
                "missing": 0,
                "modified": 0,
                "size_changed": 0,
                "type_changed": 0,
                "permission_changed": 0,
                "ownership_changed": 0,
                "invalid_target": 0,
                "pending_operations": [],
                "errors": [{
                    "code": "install_root_missing",
                    "instance": Value::Null,
                    "path": install_root.to_string_lossy(),
                    "message": "安装根不存在",
                }],
            },
        });
        if json_output {
            println!("{}", serde_json::to_string_pretty(&report).unwrap());
        }
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!("安装根不存在: {}", install_root.display()));
    }
    let pending = transaction::pending_operations(&db)?;
    if pending.is_empty() {
        crate::ownership::validate_state_storage(&db)?;
    }
    let state = match state_override.cloned().map(Ok).unwrap_or_else(|| db.load()) {
        Ok(state) => state,
        Err(error) if !pending.is_empty() => {
            let report = json!({
                "spec": SPEC_VERSION,
                "type": "integrity-report",
                "install_root": install_root.to_string_lossy(),
                "revision": db.revision().unwrap_or(0),
                "items": [],
                "summary": {
                    "status": "pending_recovery",
                    "total": 0,
                    "ok": 0,
                    "missing": 0,
                    "modified": 0,
                    "size_changed": 0,
                    "type_changed": 0,
                    "permission_changed": 0,
                    "ownership_changed": 0,
                    "invalid_target": 0,
                    "pending_operations": pending,
                    "errors": [{
                        "code": "state_unreadable",
                        "instance": Value::Null,
                        "path": db.dir.join("installed.json").to_string_lossy(),
                        "message": error.message,
                    }],
                },
            });
            if json_output {
                println!("{}", serde_json::to_string_pretty(&report).unwrap());
            }
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "存在未完成操作且状态不可读;请先恢复".to_string());
        }
        Err(error) => return Err(error),
    };
    let revision = match state_override {
        Some(state) => state.generation,
        None => db.revision()?,
    };
    let guard = crate::pathguard::PathGuard::new(install_root)?;
    let ownership_index = crate::ownership::load_index_file(&db)?;
    let mut items = Vec::new();
    let mut errors: Vec<Value> = Vec::new();

    if !state.packages.is_empty() {
        let ledgers_readable = state
            .packages
            .keys()
            .all(|instance_id| db.require_files_db(instance_id).is_ok());
        match &ownership_index {
            Some(index) if ledgers_readable => {
                if crate::ownership::validate_index_against_state(&db, &state, index).is_err() {
                    errors.push(json!({
                        "code": "ownership_index_mismatch",
                        "instance": Value::Null,
                        "path": crate::ownership::index_path(&db).to_string_lossy(),
                        "message": "所有权索引与实例账本及当前 owner 关系不一致",
                    }));
                }
            }
            // 损坏/缺失 Ledger 由下方逐实例检查报告；不在此用空账本伪造
            // Ownership 重建输入，保持只读且不保存任何索引。
            Some(_) => {}
            None => errors.push(json!({
                "code": "ownership_index_missing",
                "instance": Value::Null,
                "path": crate::ownership::index_path(&db).to_string_lossy(),
                "message": "安装实例存在但所有权索引缺失",
            })),
        }
    }

    if state.generation != 0 && state.generation != revision {
        errors.push(json!({
            "code": "state_generation_mismatch",
            "instance": Value::Null,
            "path": db.dir.join("installed.json").to_string_lossy(),
            "message": format!("generation {} != revision {}", state.generation, revision),
        }));
    }
    if let Some(root) = state.root.as_deref() {
        if root != install_root.to_string_lossy() {
            errors.push(json!({
                "code": "state_root_moved",
                "instance": Value::Null,
                "path": db.dir.join("installed.json").to_string_lossy(),
                "message": format!("记录 root={} 当前={}", root, install_root.display()),
            }));
        }
    }

    for (instance_id, info) in &state.packages {
        let ledger = match db.require_files_db(instance_id) {
            Ok(ledger) => ledger,
            Err(error) => {
                errors.push(json!({
                    "code": "ledger_missing_or_corrupt",
                    "instance": instance_id,
                    "path": db.dir.join("files").to_string_lossy(),
                    "message": error.message,
                }));
                continue;
            }
        };
        if info.ledger_sha256.as_deref() != ledger["ledger_sha256"].as_str() {
            errors.push(json!({
                "code": "state_ledger_digest_mismatch",
                "instance": instance_id,
                "path": db.dir.join("files").to_string_lossy(),
                "message": "state.ledger_sha256 与文件账摘要不一致",
            }));
        }
        if let (Some(expected), Some(actual)) = (
            info.operation_id.as_deref(),
            ledger["operation_id"].as_str(),
        ) {
            if expected != actual {
                errors.push(json!({
                    "code": "state_ledger_operation_mismatch",
                    "instance": instance_id,
                    "path": db.dir.join("files").to_string_lossy(),
                    "message": format!("state={} ledger={}", expected, actual),
                }));
            }
        }
        if info.strategy != ledger["manager"].as_str().unwrap_or("") {
            errors.push(json!({
                "code": "state_ledger_manager_mismatch",
                "instance": instance_id,
                "path": db.dir.join("files").to_string_lossy(),
                "message": format!("state strategy={} ledger manager={}", info.strategy, ledger["manager"]),
            }));
        }
        let logical_prefix = ledger["logical_prefix"].as_str().unwrap_or("/");
        if scope.is_some_and(|scope| !scope.contains(instance_id)) {
            continue;
        }

        for (relative, meta) in ledger["files"].as_object().into_iter().flatten() {
            let physical =
                match crate::profile::physical_path(install_root, logical_prefix, relative)
                    .and_then(|path| guard.check_target(&path.to_string_lossy()))
                {
                    Ok(path) => path,
                    Err(error) => {
                        errors.push(json!({
                            "code": "ledger_path_invalid",
                            "instance": instance_id,
                            "path": relative,
                            "message": error.message,
                        }));
                        continue;
                    }
                };
            let physical_text = physical.to_string_lossy().to_string();
            let expected = meta["sha256"].clone();
            if let Some(index) = &ownership_index {
                let owners = crate::ownership::entry_owners(index, &physical_text);
                if !owners.is_empty() && !owners.iter().any(|owner| owner == instance_id) {
                    let actual = crate::xpkg::sha256_file(&physical).ok().map(Value::from).unwrap_or(Value::Null);
                    items.push(integrity_item(
                        instance_id,
                        &physical_text,
                        "file",
                        expected,
                        actual,
                        "superseded",
                    ));
                    continue;
                }
            }
            match std::fs::symlink_metadata(&physical) {
                Err(_) => items.push(integrity_item(
                    instance_id,
                    &physical_text,
                    "file",
                    expected,
                    Value::Null,
                    "missing",
                )),
                Ok(observed) if observed.file_type().is_symlink() => items.push(integrity_item(
                    instance_id,
                    &physical_text,
                    "file",
                    expected,
                    json!("link"),
                    "type_changed",
                )),
                Ok(observed) if observed.is_dir() => items.push(integrity_item(
                    instance_id,
                    &physical_text,
                    "file",
                    expected,
                    json!("dir"),
                    "type_changed",
                )),
                Ok(observed) => {
                    let actual_digest = crate::xpkg::sha256_file(&physical).ok();
                    use std::os::unix::fs::MetadataExt;
                    let status =
                        if observed.len() != meta["size"].as_u64().unwrap_or(observed.len()) {
                            "size_changed"
                        } else if actual_digest.as_deref() != meta["sha256"].as_str() {
                            "modified"
                        } else if mode_of(&observed)
                            != meta["mode"].as_u64().unwrap_or(mode_of(&observed))
                        {
                            "permission_changed"
                        } else if observed.uid() as u64
                            != meta["uid"].as_u64().unwrap_or(observed.uid() as u64)
                            || observed.gid() as u64
                                != meta["gid"].as_u64().unwrap_or(observed.gid() as u64)
                        {
                            "ownership_changed"
                        } else {
                            "ok"
                        };
                    items.push(integrity_item(
                        instance_id,
                        &physical_text,
                        "file",
                        expected,
                        json!(actual_digest),
                        status,
                    ));
                }
            }
        }

        for (relative, target) in ledger["links"].as_object().into_iter().flatten() {
            let physical =
                match crate::profile::physical_path(install_root, logical_prefix, relative)
                    .and_then(|path| guard.check_target(&path.to_string_lossy()))
                {
                    Ok(path) => path,
                    Err(error) => {
                        errors.push(json!({
                            "code": "ledger_link_path_invalid",
                            "instance": instance_id,
                            "path": relative,
                            "message": error.message,
                        }));
                        continue;
                    }
                };
            let physical_text = physical.to_string_lossy().to_string();
            let expected = target.clone();
            if let Some(index) = &ownership_index {
                let owners = crate::ownership::entry_owners(index, &physical_text);
                if !owners.is_empty() && !owners.iter().any(|owner| owner == instance_id) {
                    let actual = std::fs::read_link(&physical)
                        .ok()
                        .map(|path| json!(path.to_string_lossy()))
                        .unwrap_or(Value::Null);
                    items.push(integrity_item(
                        instance_id,
                        &physical_text,
                        "link",
                        expected,
                        actual,
                        "superseded",
                    ));
                    continue;
                }
            }
            match std::fs::symlink_metadata(&physical) {
                Err(_) => items.push(integrity_item(
                    instance_id,
                    &physical_text,
                    "link",
                    expected,
                    Value::Null,
                    "missing",
                )),
                Ok(observed) if !observed.file_type().is_symlink() => items.push(integrity_item(
                    instance_id,
                    &physical_text,
                    "link",
                    expected,
                    json!("file"),
                    "type_changed",
                )),
                Ok(_) => {
                    let actual = std::fs::read_link(&physical)
                        .ok()
                        .map(|path| path.to_string_lossy().to_string());
                    let status = if actual.as_deref() != target.as_str() {
                        "modified"
                    } else if let Some(resolved) = physical
                        .parent()
                        .map(|parent| parent.join(target.as_str().unwrap_or("")))
                    {
                        if guard.check_target(&resolved.to_string_lossy()).is_err() {
                            "invalid_target"
                        } else {
                            "ok"
                        }
                    } else {
                        "invalid_target"
                    };
                    items.push(integrity_item(
                        instance_id,
                        &physical_text,
                        "link",
                        expected,
                        json!(actual),
                        status,
                    ));
                }
            }
        }

        for directory in ledger["directories"].as_array().into_iter().flatten() {
            let relative = directory["path"].as_str().unwrap_or("/");
            let physical = if relative == "/" {
                crate::profile::physical_prefix(install_root, logical_prefix)
            } else {
                crate::profile::physical_path(install_root, logical_prefix, relative)
            };
            let physical =
                match physical.and_then(|path| guard.check_directory(&path.to_string_lossy())) {
                    Ok(path) => path,
                    Err(error) => {
                        errors.push(json!({
                            "code": "ledger_directory_path_invalid",
                            "instance": instance_id,
                            "path": relative,
                            "message": error.message,
                        }));
                        continue;
                    }
                };
            let physical_text = physical.to_string_lossy().to_string();
            match std::fs::symlink_metadata(&physical) {
                Err(_) => items.push(integrity_item(
                    instance_id,
                    &physical_text,
                    "dir",
                    json!("dir"),
                    Value::Null,
                    "missing",
                )),
                Ok(observed) if !observed.is_dir() => items.push(integrity_item(
                    instance_id,
                    &physical_text,
                    "dir",
                    json!("dir"),
                    json!(if observed.file_type().is_symlink() {
                        "link"
                    } else {
                        "file"
                    }),
                    "type_changed",
                )),
                Ok(observed) => {
                    use std::os::unix::fs::MetadataExt;
                    let expected_mode = directory["mode"].as_u64().unwrap_or(mode_of(&observed));
                    let status = if mode_of(&observed) != expected_mode {
                        "permission_changed"
                    } else if observed.uid() as u64
                        != directory["uid"].as_u64().unwrap_or(observed.uid() as u64)
                        || observed.gid() as u64
                            != directory["gid"].as_u64().unwrap_or(observed.gid() as u64)
                    {
                        "ownership_changed"
                    } else {
                        "ok"
                    };
                    items.push(integrity_item(
                        instance_id,
                        &physical_text,
                        "dir",
                        json!(format!("{:04o}", expected_mode)),
                        json!(format!("{:04o}", mode_of(&observed))),
                        status,
                    ));
                }
            }
        }
    }

    // 依赖完整性：--allow_breaking_deps 之后的 broken 状态必须显式可观测。
    for (instance_id, info) in &state.packages {
        for target_id in info.dependencies.keys() {
            if target_id.starts_with("system:") || target_id.contains("/system:") {
                if !state.environment_bindings.contains_key(target_id) {
                    errors.push(json!({
                        "code": "dependency_missing",
                        "instance": instance_id,
                        "path": db.dir.join("installed.json").to_string_lossy(),
                        "message": format!("依赖绑定 {} 缺失", target_id),
                    }));
                }
                continue;
            }
            match state.packages.get(target_id) {
                None => errors.push(json!({
                    "code": "dependency_missing",
                    "instance": instance_id,
                    "path": db.dir.join("installed.json").to_string_lossy(),
                    "message": format!("依赖 {} 未安装", target_id),
                })),
                Some(dependency) if dependency.status == Some(crate::state::PackageStatus::Broken) => {
                    errors.push(json!({
                        "code": "dependency_broken",
                        "instance": instance_id,
                        "path": db.dir.join("installed.json").to_string_lossy(),
                        "message": format!("依赖 {} 处于 broken 状态", target_id),
                    }))
                }
                Some(_) => {}
            }
        }
        if info.status == Some(crate::state::PackageStatus::Broken) {
            errors.push(json!({
                "code": "instance_broken",
                "instance": instance_id,
                "path": db.dir.join("installed.json").to_string_lossy(),
                "message": "实例依赖已损坏",
            }));
        }
    }

    // 文件账存在但 state 中没有对应实例：状态与账本必须双向一致。
    let index_file = crate::ownership::index_path(&db);
    let external_dirs_file = crate::ownership::external_dirs_path(&db);
    for entry in walkdir::WalkDir::new(db.dir.join("files"))
        .into_iter()
        .flatten()
        .filter(|entry| entry.file_type().is_file())
        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
        .filter(|entry| entry.path() != index_file && entry.path() != external_dirs_file)
    {
        let Ok(value) = crate::action::read_json(entry.path()) else {
            errors.push(json!({
                "code": "ledger_unreadable",
                "instance": Value::Null,
                "path": entry.path().to_string_lossy(),
                "message": "文件账 JSON 无法解析",
            }));
            continue;
        };
        let Some(instance_id) = value["instance_id"].as_str() else {
            errors.push(json!({
                "code": "ledger_instance_missing",
                "instance": Value::Null,
                "path": entry.path().to_string_lossy(),
                "message": "文件账缺少 instance_id",
            }));
            continue;
        };
        if !state.packages.contains_key(instance_id) {
            errors.push(json!({
                "code": "orphan_ledger",
                "instance": instance_id,
                "path": entry.path().to_string_lossy(),
                "message": "文件账存在但 state 中没有该实例",
            }));
        }
    }

    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for status in [
        "ok",
        "missing",
        "modified",
        "size_changed",
        "type_changed",
        "permission_changed",
        "ownership_changed",
        "invalid_target",
        "superseded",
    ] {
        counts.insert(status.to_string(), 0u64);
    }
    for item in &items {
        let status = item["status"].as_str().unwrap_or("ok");
        *counts.entry(status.to_string()).or_insert(0) += 1;
    }
    let data_status = if counts.get("missing").copied().unwrap_or(0) > 0
        || counts.get("modified").copied().unwrap_or(0) > 0
        || counts.get("size_changed").copied().unwrap_or(0) > 0
        || counts.get("type_changed").copied().unwrap_or(0) > 0
        || counts.get("permission_changed").copied().unwrap_or(0) > 0
        || counts.get("ownership_changed").copied().unwrap_or(0) > 0
        || counts.get("invalid_target").copied().unwrap_or(0) > 0
    {
        "drift"
    } else if !errors.is_empty() {
        "corrupt"
    } else {
        "complete"
    };
    let status = if !pending.is_empty() && !allow_pending {
        "pending_recovery"
    } else {
        data_status
    };
    let report = json!({
        "spec": SPEC_VERSION,
        "type": "integrity-report",
        "install_root": install_root.to_string_lossy(),
        "revision": revision,
        "items": items,
        "summary": {
            "status": status,
            "total": counts.values().sum::<u64>(),
            "ok": counts.get("ok").copied().unwrap_or(0),
            "missing": counts.get("missing").copied().unwrap_or(0),
            "modified": counts.get("modified").copied().unwrap_or(0),
            "size_changed": counts.get("size_changed").copied().unwrap_or(0),
            "type_changed": counts.get("type_changed").copied().unwrap_or(0),
            "permission_changed": counts.get("permission_changed").copied().unwrap_or(0),
            "ownership_changed": counts.get("ownership_changed").copied().unwrap_or(0),
            "invalid_target": counts.get("invalid_target").copied().unwrap_or(0),
            "superseded": counts.get("superseded").copied().unwrap_or(0),
            "pending_operations": pending,
            "errors": errors,
        },
    });
    if json_output {
        println!("{}", serde_json::to_string_pretty(&report).unwrap());
    } else {
        crate::info!(
            "完整性: {} ({} 项, ok={}, missing={}, modified={}, type_changed={}, permission_changed={})",
            report["summary"]["status"].as_str().unwrap_or("?"),
            report["summary"]["total"].as_u64().unwrap_or(0),
            report["summary"]["ok"].as_u64().unwrap_or(0),
            report["summary"]["missing"].as_u64().unwrap_or(0),
            report["summary"]["modified"].as_u64().unwrap_or(0),
            report["summary"]["type_changed"].as_u64().unwrap_or(0),
            report["summary"]["permission_changed"].as_u64().unwrap_or(0)
        );
        for error in report["summary"]["errors"].as_array().into_iter().flatten() {
            crate::info!(
                "  {}: {}",
                error["code"].as_str().unwrap_or("?"),
                error["message"].as_str().unwrap_or("")
            );
        }
    }
    Ok(report)
}

pub(crate) fn candidate_integrity_report(
    db: &StateDb,
    state: &State,
    scope: Option<&BTreeSet<String>>,
) -> Result<Value> {
    let mut document = serde_json::to_value(state).map_err(|error| XpkgError::from_io_error("E_INSTALL_FAILED", "install", &error))?;
    document["spec"] = json!(SPEC_VERSION);
    document["type"] = json!("installed-state");
    State::from_document(document)?;
    integrity_report(db.install_root(), Some(state), scope, true, false)
        .map_err(|error| XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!("候选完整性检查失败: {}", error.message)))
}

/// `check --installed`：纯本地完整性检查；只读，不建锁、不写状态、不修改文件。
pub fn run_check_installed(install_root: &Path, json_output: bool) -> Result<()> {
    let db = StateDb::at(install_root);
    let report = db.consistent_read(|| integrity_report(install_root, None, None, false, json_output))?;
    if report["summary"]["status"] == "complete" {
        Ok(())
    } else {
        crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
            "本机安装完整性检查未通过: {}",
            report["summary"]["status"].as_str().unwrap_or("unknown")
        ))
    }
}

// ---------- undo ----------

pub fn plan_undo(install_root: &Path, allow_breaking_deps: bool) -> Result<Value> {
    crate::pathguard::reject_root_install(install_root)?;
    let db = StateDb::at(install_root);
    db.consistent_read(|| {
        crate::ownership::validate_state_storage(&db)?;
        let pending = transaction::pending_operations(&db)?;
        if !pending.is_empty() {
            return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", format!(
                "存在未完成操作，不能生成撤销计划: {}",
                pending.join(", ")
            ));
        }
        crate::transition::plan_undo_at(&db, allow_breaking_deps)
    })
}

pub fn run_undo(
    install_root: &Path,
    command: Option<&Value>,
    allow_breaking_deps: bool,
) -> Result<Vec<String>> {
    crate::pathguard::reject_root_install(install_root)?;
    let db = StateDb::at(install_root);
    if !db.dir.is_dir() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "没有可撤销的成功安装操作".to_string());
    }
    // 先获取进程级互斥锁，再读取/恢复状态；失败立即拒绝且不修改目标。
    let (_state_lock, _) = crate::transaction::lock_recover(&db)?;
    if !db.has_state() {
        return crate::xpkg::err_categorized("E_INSTALL_FAILED", "install", "没有可撤销的成功安装操作".to_string());
    }
    crate::transition::undo_last(&db, command, allow_breaking_deps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{PkgInfo, ResolvedDependency, State};

    #[test]
    fn recompute_broken_marks_missing_system_binding_as_broken_json() {
        let mut state = State::default();
        let mut info = PkgInfo::default();
        info.name = "dep".into();
        info.version = "0.1.0".into();
        info.build_id = "default".into();
        info.strategy = "tar".into();
        info.status = Some(crate::state::PackageStatus::Installed);
        info.dependencies.insert(
            "app_a/system:protobuf".into(),
            ResolvedDependency {
                name: "protobuf".into(),
                range: "1.0.0".into(),
            },
        );
        state
            .packages
            .insert("app_a/package:dep#default".into(), info);
        recompute_broken(&mut state);
        let value = serde_json::to_value(&state).unwrap();
        assert_eq!(
            value["packages"]["app_a/package:dep#default"]["status"],
            "broken"
        );
        state
            .environment_bindings
            .insert("app_a/system:protobuf".into(), serde_json::json!({}));
        recompute_broken(&mut state);
        let value = serde_json::to_value(&state).unwrap();
        assert_eq!(
            value["packages"]["app_a/package:dep#default"]["status"],
            "installed"
        );
    }

    #[test]
    fn restore_shared_owned_paths_rejects_root_internal_symlink_parent() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let sentinel = outside.join("victim");
        std::fs::write(&sentinel, "sentinel\n").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("link")).unwrap();
        let file_backup = SharedPathBackup {
            path: root.join("link/victim"),
            kind: "file".to_string(),
            data: Some(b"new\n".to_vec()),
            target: None,
            mode: 0o600,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        assert!(restore_shared_owned_paths(&root, &[file_backup]).is_err());
        assert_eq!(std::fs::read_to_string(&sentinel).unwrap(), "sentinel\n");
        let link_backup = SharedPathBackup {
            path: root.join("link/newlink"),
            kind: "symlink".to_string(),
            data: None,
            target: Some("x".to_string()),
            mode: 0o777,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        assert!(restore_shared_owned_paths(&root, &[link_backup]).is_err());
        assert!(!outside.join("newlink").exists());
    }
}
