//! xpn build:cmake/colcon 编排,拓扑序,依赖环境叠加,中立 stage 树。

use crate::graph::compute_levels;
use crate::pack::discover_projects;
use crate::xpkg::{load_xpkg, Result, RosBuildConfig, XpkgError};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

fn detect_type(source: &Path, xpkg: &crate::xpkg::Xpkg) -> &'static str {
    match xpkg
        .build_system
        .as_deref()
        .or_else(|| xpkg.build.as_ref().map(|build| build.system.as_str()))
    {
        Some("colcon") => return "ros2",
        Some("cmake") => return "cmake",
        _ => {}
    }
    if xpkg.pkg_type == "ros" {
        "ros2"
    } else if source.join("CMakeLists.txt").is_file() {
        "cmake"
    } else {
        "none"
    }
}

struct RosPreflight {
    distribution: String,
    setup_path: PathBuf,
    overlay_vars: BTreeMap<String, Vec<String>>,
    system_env: BTreeMap<String, String>,
    build_environment_sha256: String,
    cache_key: String,
}

fn ros_coded(code: &str, field: &str, message: impl Into<String>) -> XpkgError {
    crate::xpkg::ros_error(code, field, message)
}

fn parse_tool_version(output: &str) -> String {
    let re = regex::Regex::new(r"(\d+\.\d+(?:\.\d+)?)").unwrap();
    if let Some(captures) = re.captures(output) {
        return captures[1].to_string();
    }
    output.lines().next().unwrap_or("").trim().to_string()
}

fn tool_identity(command: &str) -> Result<(String, String)> {
    let path_output = std::process::Command::new("sh")
        .args(["-c", &format!("command -v {}", crate::xpkg::shell_quote(command))])
        .output()
        .map_err(|error| {
            ros_coded(
                "E_ROS_ENVIRONMENT_INVALID",
                "/build/ros/distribution",
                format!("无法查询构建工具 {}: {}", command, error),
            )
        })?;
    if !path_output.status.success() {
        return Err(ros_coded(
            "E_ROS_ENVIRONMENT_INVALID",
            "/build/ros/distribution",
            format!("缺少构建工具: {}", command),
        ));
    }
    let path = String::from_utf8_lossy(&path_output.stdout)
        .trim()
        .to_string();
    if path.is_empty() {
        return Err(ros_coded(
            "E_ROS_ENVIRONMENT_INVALID",
            "/build/ros/distribution",
            format!("无法解析构建工具路径: {}", command),
        ));
    }
    let output = std::process::Command::new(&path)
        .arg("--version")
        .output()
        .map_err(|error| {
            ros_coded(
                "E_ROS_ENVIRONMENT_INVALID",
                "/build/ros/distribution",
                format!("构建工具 {} 无法执行: {}", path, error),
            )
        })?;
    let mut version = if output.status.success() {
        parse_tool_version(&format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        ))
    } else {
        String::new()
    };
    if version.is_empty()
        && Path::new(&path)
            .file_name()
            .and_then(|name| name.to_str())
            == Some("colcon")
    {
        version = colcon_python_version(&path).unwrap_or_default();
    }
    if version.is_empty() {
        let detail = if !output.status.success() {
            format!("构建工具 {} --version 失败", path)
        } else {
            format!("无法解析构建工具版本: {}", path)
        };
        return Err(ros_coded(
            "E_ROS_ENVIRONMENT_INVALID",
            "/build/ros/distribution",
            detail,
        ));
    }
    Ok((path, version))
}

fn colcon_python_version(path: &str) -> Option<String> {
    let mut interpreters: Vec<Vec<String>> = Vec::new();
    if let Ok(text) = std::fs::read_to_string(path) {
        if let Some(shebang) = text.lines().next().and_then(|line| line.strip_prefix("#!")) {
            let parts: Vec<&str> = shebang.split_whitespace().collect();
            if let Some(program) = parts.first() {
                let base = Path::new(program).file_name().and_then(|name| name.to_str());
                if base.is_some_and(|name| name.starts_with("python")) {
                    interpreters.push(parts.iter().map(|part| part.to_string()).collect());
                } else if base == Some("env") {
                    if let Some(next) = parts.iter().skip(1).find(|part| !part.starts_with('-')) {
                        interpreters.push(vec![next.to_string()]);
                    }
                }
            }
        }
    }
    interpreters.push(vec!["python3".to_string()]);
    let script = "import importlib.metadata as m; print(m.version('colcon-core'))";
    for interpreter in interpreters {
        let Some((program, args)) = interpreter.split_first() else {
            continue;
        };
        let Ok(output) = std::process::Command::new(program)
            .args(args)
            .args(["-c", script])
            .output()
        else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let version = parse_tool_version(&String::from_utf8_lossy(&output.stdout));
        if !version.is_empty() {
            return Some(version);
        }
    }
    None
}

fn base_ros_version(distribution: &str) -> String {
    let base = Path::new("/opt/ros").join(distribution);
    let package_xml = base.join("share/ros_environment/package.xml");
    if let Ok(text) = std::fs::read_to_string(&package_xml) {
        if let Some(version) = regex::Regex::new(r"<version>\s*([0-9]+\.[0-9]+\.[0-9]+)\s*</version>")
            .ok()
            .and_then(|re| re.captures(&text))
            .map(|caps| caps[1].to_string())
        {
            return version;
        }
    }
    for name in ["VERSION", ".rosversion", "version"] {
        if let Ok(text) = std::fs::read_to_string(base.join(name)) {
            if let Ok(version) = crate::xpkg::parse_version(text.trim()) {
                return format!("{}.{}.{}", version.0, version.1, version.2);
            }
        }
    }
    if let Ok(output) = std::process::Command::new("dpkg-query")
        .args([
            "-W",
            "-f=${Version}",
            &format!("ros-{}-ros-environment", distribution),
        ])
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let version = parse_tool_version(&text);
            if version.split('.').count() == 3 {
                return version;
            }
        }
    }
    "0.0.0".to_string()
}

fn tree_sha256(root: &Path) -> Result<String> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let mut entries = Vec::new();
    for entry in walkdir::WalkDir::new(root)
        .follow_links(false)
        .sort_by_file_name()
    {
        let entry = entry.map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
        let relative = entry
            .path()
            .strip_prefix(root)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        if relative.is_empty() {
            continue;
        }
        let metadata = std::fs::symlink_metadata(entry.path())
            .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
        let mode = metadata.permissions().mode() & 0o7777;
        let uid = metadata.uid();
        let gid = metadata.gid();
        if metadata.file_type().is_symlink() {
            let target = std::fs::read_link(entry.path())
                .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?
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
        .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
    Ok(crate::xpkg::sha256_bytes(text.as_bytes()))
}

fn overlay_vars_for_prefixes(
    output_root: &Path,
    distro: &str,
    overlays: &[(String, PathBuf, String)],
) -> BTreeMap<String, Vec<String>> {
    let mut prefixes = Vec::new();
    for (_, stage, _) in overlays {
        for candidate in [
            stage.clone(),
            stage.join("sdk"),
            stage.join("ros").join(distro),
        ] {
            if candidate.is_dir() {
                let text = candidate.to_string_lossy().to_string();
                if !prefixes.contains(&text) {
                    prefixes.push(text);
                }
            }
        }
    }
    let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
    if prefixes.is_empty() {
        return values;
    }
    for var in ["CMAKE_PREFIX_PATH", "AMENT_PREFIX_PATH"] {
        values.insert(var.to_string(), prefixes.clone());
    }
    let libs: Vec<String> = prefixes
        .iter()
        .flat_map(|prefix| {
            ["lib", "lib64"]
                .into_iter()
                .map(|dir| Path::new(prefix).join(dir))
                .filter(|path| path.is_dir())
                .map(|path| path.to_string_lossy().to_string())
        })
        .collect();
    if !libs.is_empty() {
        values.insert("LD_LIBRARY_PATH".into(), libs.clone());
        values.insert("LIBRARY_PATH".into(), libs);
    }
    let includes: Vec<String> = prefixes
        .iter()
        .map(|prefix| Path::new(prefix).join("include"))
        .filter(|path| path.is_dir())
        .map(|path| path.to_string_lossy().to_string())
        .collect();
    if !includes.is_empty() {
        values.insert("CPATH".into(), includes);
    }
    let pkg_configs: Vec<String> = prefixes
        .iter()
        .flat_map(|prefix| {
            ["lib/pkgconfig", "lib64/pkgconfig", "share/pkgconfig"]
                .into_iter()
                .map(|dir| Path::new(prefix).join(dir))
                .filter(|path| path.is_dir())
                .map(|path| path.to_string_lossy().to_string())
        })
        .collect();
    if !pkg_configs.is_empty() {
        values.insert("PKG_CONFIG_PATH".into(), pkg_configs);
    }
    let bins: Vec<String> = prefixes
        .iter()
        .map(|prefix| Path::new(prefix).join("bin"))
        .filter(|path| path.is_dir())
        .map(|path| path.to_string_lossy().to_string())
        .collect();
    if !bins.is_empty() {
        values.insert("PATH".into(), bins);
    }
    let _ = output_root;
    values
}

fn ros_preflight(
    opts: &BuildOptions,
    xpkg: &crate::xpkg::Xpkg,
    proj_type: &str,
) -> Result<Option<RosPreflight>> {
    if proj_type != "ros2" {
        return Ok(None);
    }
    let config: &RosBuildConfig = xpkg
        .build
        .as_ref()
        .and_then(|build| build.ros.as_ref())
        .ok_or_else(|| {
            ros_coded(
                "E_ROS_DISTRIBUTION_INVALID",
                "/build/ros/distribution",
                "colcon/ROS 构建必须显式声明 build.ros.distribution，无默认值",
            )
        })?;
    crate::xpkg::validate_ros_build(config)?;
    let distribution = config.distribution.clone();
    let setup_path = PathBuf::from("/opt/ros").join(&distribution).join("setup.bash");
    let metadata = match std::fs::symlink_metadata(&setup_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(ros_coded(
                "E_ROS_ENVIRONMENT_MISSING",
                "/build/ros/distribution",
                format!("ROS 基础环境不存在: {}", setup_path.display()),
            ))
        }
        Err(error) => {
            return Err(ros_coded(
                "E_ROS_ENVIRONMENT_INVALID",
                "/build/ros/distribution",
                format!("无法读取 ROS 基础环境 {}: {}", setup_path.display(), error),
            ))
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ros_coded(
            "E_ROS_ENVIRONMENT_INVALID",
            "/build/ros/distribution",
            format!("ROS 基础 setup 必须是普通文件: {}", setup_path.display()),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & 0o444 == 0 {
            return Err(ros_coded(
                "E_ROS_ENVIRONMENT_INVALID",
                "/build/ros/distribution",
                format!("ROS 基础 setup 不可读: {}", setup_path.display()),
            ));
        }
    }
    std::fs::File::open(&setup_path).map_err(|error| {
        ros_coded(
            "E_ROS_ENVIRONMENT_INVALID",
            "/build/ros/distribution",
            format!("ROS 基础 setup 不可读 {}: {}", setup_path.display(), error),
        )
    })?;
    let setup_sha256 = crate::xpkg::sha256_file(&setup_path)?;
    let base_version = base_ros_version(&distribution);

    // 受控环境验证 setup 执行与 ROS 身份；清除 ambient ROS*/AMENT*/COLCON*/BASH_ENV。
    let probe_home = tempfile::tempdir().map_err(|error| {
        ros_coded(
            "E_ROS_ENVIRONMENT_INVALID",
            "/build/ros/distribution",
            format!("无法创建 ROS 预检临时目录: {}", error),
        )
    })?;
    let probe = std::process::Command::new("bash")
        .args([
            "--noprofile",
            "--norc",
            "-c",
            &format!(
                "set -e; source {} >/dev/null 2>&1; printf '%s' \"${{ROS_DISTRO:-}}\"",
                crate::xpkg::shell_quote(&setup_path.to_string_lossy())
            ),
        ])
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("HOME", probe_home.path())
        .output()
        .map_err(|error| {
            ros_coded(
                "E_ROS_ENVIRONMENT_INVALID",
                "/build/ros/distribution",
                format!("ROS setup 执行失败: {}", error),
            )
        })?;
    if !probe.status.success()
        || String::from_utf8_lossy(&probe.stdout).trim() != distribution
    {
        return Err(ros_coded(
            "E_ROS_ENVIRONMENT_INVALID",
            "/build/ros/distribution",
            format!(
                "ROS setup 执行失败或 ROS_DISTRO 身份与声明不一致: 期望 {}，实际 {:?}",
                distribution,
                String::from_utf8_lossy(&probe.stdout)
            ),
        ));
    }

    // 工作区包索引（用于 overlay 闭包与发行版一致性校验）。
    let mut workspace: BTreeMap<(String, String, String), (PathBuf, crate::xpkg::Xpkg)> =
        BTreeMap::new();
    let source_canonical = std::fs::canonicalize(opts.source).unwrap_or_else(|_| opts.source.to_path_buf());
    for project in discover_projects(opts.workdir) {
        if std::fs::canonicalize(&project).unwrap_or_else(|_| project.clone()) == source_canonical {
            continue;
        }
        let Ok(candidate) = load_xpkg(&project.join("xpkg.json")) else {
            continue;
        };
        let build_id = crate::xpkg::default_build_id(&candidate);
        workspace.insert(
            (candidate.name.clone(), candidate.version.clone(), build_id),
            (project, candidate),
        );
    }

    let mut overlays = Vec::new();
    let mut declared_variants = BTreeSet::new();
    for variant in &config.overlays {
        let (name, version, build_id) = crate::xpkg::parse_overlay_variant(variant)?;
        let (project, candidate) = workspace
            .get(&(name.clone(), version.clone(), build_id.clone()))
            .ok_or_else(|| {
                ros_coded(
                    "E_ROS_OVERLAY_INVALID",
                    "/build/ros/overlays",
                    format!("未知 overlay 变体: {}", variant),
                )
            })?;
        if detect_type(project, candidate) != "ros2" {
            return Err(ros_coded(
                "E_ROS_OVERLAY_INVALID",
                "/build/ros/overlays",
                format!("非 ROS/colcon 依赖不能进入 overlays: {}", variant),
            ));
        }
        let overlay_ros = candidate
            .build
            .as_ref()
            .and_then(|build| build.ros.as_ref())
            .ok_or_else(|| {
                ros_coded(
                    "E_ROS_OVERLAY_CONFLICT",
                    "/build/ros/overlays",
                    format!("ROS overlay 缺少 build.ros.distribution: {}", variant),
                )
            })?;
        crate::xpkg::validate_ros_build(overlay_ros)?;
        if overlay_ros.distribution != distribution {
            return Err(ros_coded(
                "E_ROS_OVERLAY_CONFLICT",
                "/build/ros/overlays",
                format!(
                    "ROS overlay {} 发行版不一致: {} != {}",
                    variant, overlay_ros.distribution, distribution
                ),
            ));
        }
        let successful = opts
            .output_root
            .join("build")
            .join(&name)
            .join(&version)
            .join(&build_id)
            .join("successful.json");
        if !successful.is_file() {
            return Err(ros_coded(
                "E_ROS_OVERLAY_INVALID",
                "/build/ros/overlays",
                format!("overlay 依赖 stage 尚未成功发布: {}", variant),
            ));
        }
        let pointer = crate::action::pointer_with_recovery(&successful)?;
        let stage = PathBuf::from(pointer["output"]["stage"].as_str().unwrap_or(""));
        if !stage.is_dir() {
            return Err(ros_coded(
                "E_ROS_OVERLAY_INVALID",
                "/build/ros/overlays",
                format!("overlay stage 不存在: {}", variant),
            ));
        }
        let stage_sha256 = tree_sha256(&stage)?;
        declared_variants.insert(variant.clone());
        overlays.push((variant.clone(), stage, stage_sha256));
    }

    // 计算直接及传递 ROS/colcon overlay 闭包，必须与声明数组精确匹配。
    let mut expected_variants: BTreeSet<String> = BTreeSet::new();
    let mut queue: Vec<crate::xpkg::Xpkg> = vec![xpkg.clone()];
    let mut visited: BTreeSet<String> = BTreeSet::new();
    while let Some(current) = queue.pop() {
        if !visited.insert(format!("{}@{}", current.name, current.version)) {
            continue;
        }
        for (dep_name, dependency) in &current.dependencies {
            if dependency.provider != "package" {
                continue;
            }
            let mut candidates: Vec<(String, PathBuf, crate::xpkg::Xpkg)> = workspace
                .iter()
                .filter(|((name, _, _), (_, candidate))| {
                    name == dep_name
                        && crate::xpkg::version_satisfies(&candidate.version, &dependency.range)
                        && dependency
                            .build
                            .as_ref()
                            .is_none_or(|selector| selector.matches_xpkg_selector(candidate))
                })
                .map(|((_, version, build_id), (path, candidate))| {
                    (
                        format!("{}@{}#{}", candidate.name, version, build_id),
                        path.clone(),
                        candidate.clone(),
                    )
                })
                .collect();
            candidates.sort_by(|left, right| right.0.cmp(&left.0));
            if let Some((variant, path, candidate)) = candidates.into_iter().next() {
                if detect_type(&path, &candidate) == "ros2" {
                    expected_variants.insert(variant);
                }
                queue.push(candidate);
            }
        }
    }
    if expected_variants != declared_variants {
        return Err(ros_coded(
            "E_ROS_OVERLAY_INVALID",
            "/build/ros/overlays",
            format!(
                "overlays 必须精确列出 ROS/colcon 依赖闭包；缺少={:?} 多余={:?}",
                expected_variants
                    .difference(&declared_variants)
                    .cloned()
                    .collect::<Vec<_>>(),
                declared_variants
                    .difference(&expected_variants)
                    .cloned()
                    .collect::<Vec<_>>()
            ),
        ));
    }

    let overlay_vars = overlay_vars_for_prefixes(&opts.output_root, &distribution, &overlays);
    let mut system_env = BTreeMap::new();
    apply_system_environments(opts.workdir, xpkg, &mut system_env)?;
    let mut system_definitions = Vec::new();
    let mut catalog_path = None;
    let mut current = Some(opts.workdir);
    while let Some(directory) = current {
        let candidate = directory.join("environments.json");
        if candidate.is_file() {
            catalog_path = Some(candidate);
            break;
        }
        current = directory.parent();
    }
    if let Some(path) = catalog_path {
        let catalog: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(&path).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?,
        )
        .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
        for (name, dependency) in xpkg
            .dependencies
            .iter()
            .filter(|(_, dependency)| dependency.provider == "system")
        {
            let requested = dependency.environment.as_deref().unwrap_or("");
            let matches: Vec<_> = catalog["environments"]
                .as_object()
                .into_iter()
                .flatten()
                .filter(|(key, _)| {
                    key.as_str() == requested || key.ends_with(&format!(":{}", requested))
                })
                .collect();
            if matches.len() == 1 {
                let canonical = serde_json::to_string(matches[0].1)
                    .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
                system_definitions.push(serde_json::json!({
                    "dependency": name,
                    "environment": requested,
                    "range": dependency.range,
                    "definition_sha256": crate::xpkg::sha256_bytes(canonical.as_bytes()),
                }));
            }
        }
    }
    let system_digest = crate::xpkg::sha256_bytes(
        serde_json::to_string(&serde_json::json!({
            "env": system_env,
            "definitions": system_definitions,
        }))
        .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?
        .as_bytes(),
    );
    let colcon = tool_identity("colcon")?;
    let cmake_command = xpkg
        .build_tools
        .get("cmake")
        .map(|tool| tool.path.as_str())
        .unwrap_or("cmake");
    let cmake = tool_identity(cmake_command)?;
    let compiler_command = std::env::var("CC").unwrap_or_else(|_| "cc".to_string());
    let compiler = tool_identity(&compiler_command)?;
    let mut toolchain_env = BTreeMap::new();
    for key in ["CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS"] {
        if let Ok(value) = std::env::var(key) {
            toolchain_env.insert(key.to_string(), value);
        }
    }
    let digest_input = serde_json::json!({
        "environment_policy_version": "xpn-ros-env-v1",
        "distribution": distribution,
        "base": {
            "setup_path": setup_path.to_string_lossy(),
            "sha256": setup_sha256,
            "version": base_version,
        },
        "overlays": overlays.iter().map(|(variant, _, stage_sha256)| {
            serde_json::json!({"variant": variant, "stage_sha256": stage_sha256})
        }).collect::<Vec<_>>(),
        "system_environment": {"digest": system_digest},
        "tools": {
            "colcon": {"path": colcon.0, "version": colcon.1},
            "cmake": {"path": cmake.0, "version": cmake.1},
            "compiler": {"path": compiler.0, "version": compiler.1},
        },
        "toolchain_env": toolchain_env,
    });
    let canonical = serde_json::to_string(&digest_input)
        .map_err(|e| XpkgError::io_categorized("E_BUILD_FAILED", "build", &e, format!("build_environment_sha256 序列化失败: {}", e)))?;
    let build_environment_sha256 = crate::xpkg::sha256_bytes(canonical.as_bytes());
    Ok(Some(RosPreflight {
        distribution,
        setup_path,
        overlay_vars,
        system_env,
        build_environment_sha256: build_environment_sha256.clone(),
        cache_key: build_environment_sha256,
    }))
}

fn layer_env(
    output_root: &Path,
    distro: &str,
    allowed: &BTreeSet<String>,
    env: &mut BTreeMap<String, String>,
) -> Result<Vec<String>> {
    let mut prefixes = Vec::new();
    let stage_root = output_root.join("stage");
    for name in allowed {
        let parts: Vec<&str> = name.split(['@', '#']).collect();
        let child = if parts.len() == 3 {
            let variant_root = output_root
                .join("build")
                .join(parts[0])
                .join(parts[1])
                .join(parts[2]);
            let successful = variant_root.join("successful.json");
            if successful.is_file() {
                let pointer = crate::action::pointer_with_recovery(&successful)?;
                PathBuf::from(pointer["output"]["stage"].as_str().unwrap_or(""))
            } else {
                return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!("依赖 stage 尚未成功发布: {}", name));
            }
        } else {
            stage_root.join(name)
        };
        let mut candidates = vec![child.clone(), child.join("sdk")];
        if !distro.is_empty() {
            candidates.push(child.join("ros").join(distro));
        }
        for candidate in candidates {
            if candidate.is_dir() {
                prefixes.push(candidate.to_string_lossy().to_string());
            }
        }
    }
    prefixes.sort();
    prefixes.dedup();
    if !prefixes.is_empty() {
        let prepend = |var: &str, values: Vec<String>, env: &mut BTreeMap<String, String>| {
            if values.is_empty() {
                return;
            }
            let existing = env.get(var).cloned().unwrap_or_default();
            env.insert(
                var.to_string(),
                if existing.is_empty() {
                    values.join(":")
                } else {
                    format!("{}:{}", values.join(":"), existing)
                },
            );
        };
        prepend("CMAKE_PREFIX_PATH", prefixes.clone(), env);
        prepend("AMENT_PREFIX_PATH", prefixes.clone(), env);
        let library_dirs: Vec<String> = prefixes
            .iter()
            .flat_map(|prefix| ["lib", "lib64"].map(|dir| Path::new(prefix).join(dir)))
            .filter(|path| path.is_dir())
            .map(|path| path.to_string_lossy().to_string())
            .collect();
        prepend("LD_LIBRARY_PATH", library_dirs.clone(), env);
        prepend("LIBRARY_PATH", library_dirs, env);
        let include_dirs: Vec<String> = prefixes
            .iter()
            .map(|prefix| Path::new(prefix).join("include"))
            .filter(|path| path.is_dir())
            .map(|path| path.to_string_lossy().to_string())
            .collect();
        prepend("CPATH", include_dirs, env);
        let pkg_config_dirs: Vec<String> = prefixes
            .iter()
            .flat_map(|prefix| {
                ["lib/pkgconfig", "lib64/pkgconfig", "share/pkgconfig"]
                    .map(|dir| Path::new(prefix).join(dir))
            })
            .filter(|path| path.is_dir())
            .map(|path| path.to_string_lossy().to_string())
            .collect();
        prepend("PKG_CONFIG_PATH", pkg_config_dirs, env);
    }
    Ok(prefixes)
}

fn run_cmd(
    argv: &[String],
    cwd: &Path,
    env: &BTreeMap<String, String>,
    log_file: &Path,
) -> Result<()> {
    crate::log::verbose(&format!("执行: {} (cwd={})", argv.join(" "), cwd.display()));
    let out_log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_file)
        .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(log_file, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
    }
    let err_log = out_log.try_clone().map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
    let status = std::process::Command::new(&argv[0])
        .args(&argv[1..])
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdout(out_log)
        .stderr(err_log)
        .status()
        .map_err(|e| XpkgError::io_categorized("E_BUILD_FAILED", "build", &e, format!("执行失败 {:?}: {}", argv[0], e)))?;
    if !status.success() {
        return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!(
            "构建失败(日志 {}): {}",
            log_file.display(),
            argv.join(" ")
        ));
    }
    Ok(())
}

fn copy_prebuilt_payload(source: &Path, stage: &Path) -> Result<()> {
    let payload = source.join("payload");
    if !payload.is_dir() {
        return Ok(());
    }
    for entry in walkdir::WalkDir::new(&payload).sort_by_file_name() {
        let entry = entry.map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
        let relative = entry.path().strip_prefix(&payload).unwrap();
        if relative.as_os_str().is_empty() {
            continue;
        }
        crate::xpkg::validate_payload_path(&relative.to_string_lossy())?;
        let target = stage.join(relative);
        std::fs::create_dir_all(target.parent().unwrap()).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
        if entry.file_type().is_symlink() {
            let link = std::fs::read_link(entry.path()).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
            crate::xpkg::validate_link_target(
                &relative.to_string_lossy(),
                &link.to_string_lossy(),
            )?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&link, &target).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
            #[cfg(not(unix))]
            return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!(
                "当前平台不支持预编译符号链接: {}",
                target.display()
            ));
        } else if entry.file_type().is_file() {
            std::fs::copy(entry.path(), &target).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
        }
    }
    Ok(())
}

fn ros_environment_from(mut lookup: impl FnMut(&str) -> Option<String>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in ["PATH", "LANG", "LC_ALL", "TERM"] {
        if let Some(value) = lookup(key) {
            env.insert(key.to_string(), value);
        }
    }
    for key in ["CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS"] {
        if let Some(value) = lookup(key) {
            env.insert(key.to_string(), value);
        }
    }
    env
}

pub struct BuildOptions<'a> {
    pub source: &'a Path,
    pub workdir: &'a Path,
    pub output_root: &'a Path,
    pub jobs: Option<usize>,
    pub stage_deps: Option<&'a BTreeSet<String>>,
    pub command: Option<serde_json::Value>,
}

pub fn run_build(opts: &BuildOptions) -> Result<PathBuf> {
    let xpkg = load_xpkg(&opts.source.join("xpkg.json"))?;
    let proj_type = detect_type(opts.source, &xpkg);
    // D15：全部构建环境配置/基础 setup/overlay 闭包错误必须在 Action 与 colcon 前拒绝。
    let ros = ros_preflight(opts, &xpkg, proj_type)?;
    let build_id = crate::xpkg::default_build_id(&xpkg);
    let scope = opts
        .output_root
        .join("build")
        .join(&xpkg.name)
        .join(&xpkg.version)
        .join(&build_id);
    let mut action = crate::action::Action::new(
        opts.output_root,
        "build",
        serde_json::json!({
            "source": opts.source, "name": xpkg.name, "version": xpkg.version, "build_id": build_id,
            "xpkg_sha256": crate::xpkg::sha256_file(&opts.source.join("xpkg.json"))?,
            "build_environment_sha256": ros.as_ref().map(|value| value.build_environment_sha256.clone()),
            "command": opts.command,
        }),
        Some(scope.join("action.lock")),
    )?;
    match run_build_inner(opts, &action.id, ros.as_ref()) {
        Ok((stage, mut publication)) => {
            let mut output = serde_json::json!({
                "stage": stage,
                "stage_sha256": tree_sha256(&stage)?,
                "build_config_hash": crate::xpkg::build_config_hash(&xpkg),
                "arch": crate::pack::host_arch(),
            });
            if let Some(pre) = ros.as_ref() {
                output["build_environment_sha256"] = serde_json::json!(pre.build_environment_sha256);
                output["cache_dir"] = serde_json::json!(scope.join(&pre.cache_key));
            }
            let pointer = scope.join("successful.json");
            publication.protect(&[
                action.record_path().to_path_buf(),
                action.result_path(),
                pointer.clone(),
            ])?;
            action.succeed_and_publish(output, &pointer)?;
            publication.commit()?;
            action.complete();
            Ok(stage)
        }
        Err(error) => {
            // D15：失败不得留下临时 stage 或覆盖旧失败日志。
            let temp_stage = opts
                .output_root
                .join("stage")
                .join(&xpkg.name)
                .join(&xpkg.version)
                .join(&build_id)
                .join(format!(".{}.tmp", action.id));
            let _ = std::fs::remove_dir_all(&temp_stage);
            action.fail(&error);
            Err(error)
        }
    }
}

fn run_build_inner(
    opts: &BuildOptions,
    operation_id: &str,
    ros: Option<&RosPreflight>,
) -> Result<(PathBuf, crate::action::Publication)> {
    let source = opts.source;
    let xpkg = load_xpkg(&source.join("xpkg.json"))?;
    let name = &xpkg.name;
    let proj_type = detect_type(source, &xpkg);
    if proj_type == "none" && !source.join("payload").is_dir() && xpkg.pkg_type != "meta" {
        return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!(
            "无构建内容(无 CMakeLists.txt/package.xml 或 payload/): {}",
            source.display()
        ));
    }

    let build_id = crate::xpkg::default_build_id(&xpkg);
    let variant = format!("{}@{}#{}", name, xpkg.version, build_id);
    let mut build_dir = opts
        .output_root
        .join("build")
        .join(name)
        .join(&xpkg.version)
        .join(&build_id);
    if let Some(pre) = ros {
        build_dir = build_dir.join(&pre.cache_key);
    }
    let stage_dir = opts
        .output_root
        .join("stage")
        .join(name)
        .join(&xpkg.version)
        .join(&build_id)
        .join(format!(".{}.tmp", operation_id));
    let final_stage = stage_dir.parent().unwrap().join(operation_id);
    let logs_dir = opts.output_root.join("logs");
    std::fs::create_dir_all(&logs_dir).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
    // D15：每次构建 operation 使用独立日志文件，重试不得覆盖旧失败日志。
    let log_file = logs_dir.join(format!(
        "{}_{}.log",
        variant.replace(['@', '#'], "_"),
        operation_id
    ));
    if stage_dir.exists() {
        std::fs::remove_dir_all(&stage_dir).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
    }
    std::fs::create_dir_all(&stage_dir).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;

    if proj_type == "none" {
        copy_prebuilt_payload(source, &stage_dir)?;
        std::fs::write(
            &log_file,
            format!(
                "build_id={}\nbuild_type=prebuilt-or-payload\nsource={}\n",
                build_id,
                source.display()
            ),
        )
        .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
        let publication =
            crate::action::publish_guard(opts.output_root, &[(stage_dir, final_stage.clone())])?;
        crate::info!("构建完成: {} (payload/预编译产物)", name);
        crate::info!("  stage: {}", final_stage.display());
        crate::info!("  日志:  {}", log_file.display());
        return Ok((final_stage, publication));
    }

    let direct: BTreeSet<String> = discover_projects(opts.workdir)
        .into_iter()
        .filter_map(|path| {
            let dep = load_xpkg(&path.join("xpkg.json")).ok()?;
            let requirement = xpkg.dependencies.get(&dep.name)?;
            if requirement.provider != "package"
                || !crate::xpkg::version_satisfies(&dep.version, &requirement.range)
            {
                return None;
            }
            let build_matches = requirement
                .build
                .as_ref()
                .is_none_or(|selector| selector.matches_xpkg_selector(&dep));
            if !build_matches {
                return None;
            }
            Some(format!(
                "{}@{}#{}",
                dep.name,
                dep.version,
                crate::xpkg::default_build_id(&dep)
            ))
        })
        .collect();
    let allowed = opts.stage_deps.unwrap_or(&direct);
    let mut env: BTreeMap<String, String>;
    if ros.is_some() {
        // D15：受控环境只保留受控基础变量与公开白名单工具链变量；
        // ambient ROS*/AMENT*/COLCON*/BASH_ENV/Python 路径不进入构建环境。
        env = ros_environment_from(|key| std::env::var(key).ok());
        let home = build_dir.join("home");
        let colcon_home = build_dir.join("colcon-home");
        let tmpdir = build_dir.join("tmp");
        for directory in [&home, &colcon_home, &tmpdir] {
            std::fs::create_dir_all(directory).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
        }
        env.insert("HOME".into(), home.to_string_lossy().to_string());
        env.insert(
            "COLCON_HOME".into(),
            colcon_home.to_string_lossy().to_string(),
        );
        for key in ["TMPDIR", "TEMP", "TMP"] {
            env.insert(key.into(), tmpdir.to_string_lossy().to_string());
        }
        env.insert("PYTHONNOUSERSITE".into(), "1".into());
    } else {
        env = std::env::vars().collect();
        let layered = layer_env(opts.output_root, "", allowed, &mut env)?;
        if !layered.is_empty() {
            crate::log::verbose(&format!("环境叠加 {} 个 stage 前缀", layered.len()));
            for p in &layered {
                crate::log::trace(p);
            }
        }
        apply_system_environments(opts.workdir, &xpkg, &mut env)?;
    }
    let mut cmake_bin = "cmake".to_string();
    for (tool_name, tool) in &xpkg.build_tools {
        if tool.arch != "all" && tool.arch != crate::pack::host_arch() {
            return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!("host 工具 {} arch 不符: {}", tool_name, tool.arch));
        }
        let output = std::process::Command::new(&tool.path)
            .arg("--version")
            .output()
            .map_err(|e| {
                XpkgError::new_categorized("E_BUILD_FAILED", "build", format!(
                    "host 工具 {} 不可执行 {}: {}",
                    tool_name, tool.path, e
                ))
            })?;
        if !output.status.success() {
            return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!("host 工具 {} 执行失败", tool_name));
        }
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        if !text.contains(&tool.version) {
            return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!(
                "host 工具 {} 版本不符:需要 {},实际 {:?}",
                tool_name, tool.version, text
            ));
        }
        if tool_name == "cmake" {
            cmake_bin = tool.path.clone();
        }
    }
    let jobs = opts.jobs.unwrap_or_else(num_cpus);
    let build_type = match xpkg
        .build
        .as_ref()
        .map(|build| build.build_type.as_str())
        .unwrap_or("release")
    {
        "debug" => "Debug",
        _ => "Release",
    };

    let audit_variables = [
        "CMAKE_PREFIX_PATH",
        "AMENT_PREFIX_PATH",
        "PKG_CONFIG_PATH",
        "PKG_CONFIG_LIBDIR",
        "LIBRARY_PATH",
        "LD_LIBRARY_PATH",
        "CPATH",
        "PATH",
    ];
    let mut audit = format!("build_id={}\nbuild_type={}\n", build_id, build_type);
    for name in audit_variables {
        if let Some(value) = env.get(name) {
            audit.push_str(&format!("{}={}\n", name, value));
        }
    }
    for (name, value) in env.iter().filter(|(name, _)| name.starts_with("XPN_ENV_")) {
        audit.push_str(&format!("{}={}\n", name, value));
    }
    std::fs::write(&log_file, audit).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;

    match proj_type {
        "cmake" => {
            let mut configure = vec![
                cmake_bin.clone(),
                "-S".into(),
                source.to_string_lossy().into(),
                "-B".into(),
                build_dir.to_string_lossy().into(),
                format!("-DCMAKE_BUILD_TYPE={}", build_type),
                format!("-DCMAKE_INSTALL_PREFIX={}", stage_dir.display()),
                "-DCMAKE_INSTALL_LIBDIR=lib".into(),
                "-DBUILD_TESTING=OFF".into(),
            ];
            configure.extend(xpkg.cmake_args.iter().cloned());
            run_cmd(&configure, source, &env, &log_file)?;
            run_cmd(
                &[
                    cmake_bin.clone(),
                    "--build".into(),
                    build_dir.to_string_lossy().into(),
                    "--parallel".into(),
                    jobs.to_string(),
                ],
                source,
                &env,
                &log_file,
            )?;
            run_cmd(
                &[
                    cmake_bin.clone(),
                    "--install".into(),
                    build_dir.to_string_lossy().into(),
                ],
                source,
                &env,
                &log_file,
            )?;
        }
        "ros2" => {
            let pre = ros.ok_or_else(|| {
                ros_coded(
                    "E_ROS_DISTRIBUTION_INVALID",
                    "/build/ros/distribution",
                    "ROS 构建缺少已校验的 build.ros 环境".to_string(),
                )
            })?;
            let mut script = String::from("set -e\n");
            script.push_str(&format!(
                "source {} >/dev/null 2>&1\n",
                crate::xpkg::shell_quote(&pre.setup_path.to_string_lossy())
            ));
            script.push_str(&format!(
                "if [ \"${{ROS_DISTRO:-}}\" != {} ]; then echo 'ROS_DISTRO identity mismatch' >&2; exit 43; fi\n",
                crate::xpkg::shell_quote(&pre.distribution)
            ));
            let mut vars: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (var, values) in &pre.overlay_vars {
                vars.entry(var.clone()).or_default().extend(values.clone());
            }
            for (var, value) in &pre.system_env {
                if var.starts_with("XPN_ENV_") {
                    script.push_str(&format!(
                        "export {}={}\n",
                        var,
                        crate::xpkg::shell_quote(value)
                    ));
                    continue;
                }
                let dirs: Vec<String> = value
                    .split(':')
                    .filter(|item| !item.is_empty())
                    .map(str::to_string)
                    .collect();
                if !dirs.is_empty() {
                    vars.entry(var.clone()).or_default().extend(dirs);
                }
            }
            // D15 优先级：声明 overlay 顺序 > 显式 system 环境 > 基础 ROS。
            for (var, dirs) in vars {
                if dirs.is_empty() {
                    continue;
                }
                let prefix = dirs.join(":");
                script.push_str(&format!(
                    "export {}=\"{}${{{}:+:${}}}\"\n",
                    var,
                    prefix.replace('\\', "\\\\").replace('"', "\\\"").replace('$', "\\$"),
                    var,
                    var
                ));
            }
            let mut colcon = format!(
                "colcon build --merge-install --build-base {} --install-base {} --cmake-force-configure --cmake-args -DCMAKE_BUILD_TYPE={}",
                crate::xpkg::shell_quote(&build_dir.to_string_lossy()),
                crate::xpkg::shell_quote(&stage_dir.to_string_lossy()),
                crate::xpkg::shell_quote(build_type)
            );
            for arg in &xpkg.cmake_args {
                colcon.push(' ');
                colcon.push_str(&crate::xpkg::shell_quote(arg));
            }
            script.push_str(&colcon);
            script.push('\n');
            run_cmd(
                &["bash".into(), "--noprofile".into(), "--norc".into(), "-c".into(), script],
                source,
                &env,
                &log_file,
            )?;
            for pattern in [
                "setup.bash",
                "setup.sh",
                "setup.zsh",
                "setup.ps1",
                "local_setup.bash",
                "local_setup.sh",
                "local_setup.zsh",
                "local_setup.ps1",
                ".colcon_install_layout",
                "COLCON_IGNORE",
                ".catkin",
            ] {
                let target = stage_dir.join(pattern);
                if target.exists() {
                    let _ = std::fs::remove_file(&target);
                }
            }
            if let Ok(rd) = std::fs::read_dir(&stage_dir) {
                for f in rd.flatten() {
                    let name = f.file_name().to_string_lossy().to_string();
                    if name.starts_with("_local_setup_util_") && name.ends_with(".py") {
                        let _ = std::fs::remove_file(f.path());
                    }
                }
            }
        }
        _ => unreachable!(),
    }

    let publication =
        crate::action::publish_guard(opts.output_root, &[(stage_dir, final_stage.clone())])
            .map_err(|e| XpkgError::io_categorized("E_BUILD_FAILED", "build", &e, format!("发布 stage 失败: {}", e)))?;
    crate::info!("构建完成: {} ({})", name, proj_type);
    crate::info!("  stage: {}", final_stage.display());
    crate::info!("  日志:  {}", log_file.display());
    Ok((final_stage, publication))
}

fn num_cpus() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(8)
}

fn dependency_closure(name: &str, deps: &BTreeMap<String, Vec<String>>) -> BTreeSet<String> {
    let mut result = BTreeSet::new();
    let mut pending = deps.get(name).cloned().unwrap_or_default();
    while let Some(next) = pending.pop() {
        if result.insert(next.clone()) {
            pending.extend(deps.get(&next).cloned().unwrap_or_default());
        }
    }
    result
}

fn apply_system_environments(
    workdir: &Path,
    xpkg: &crate::xpkg::Xpkg,
    env: &mut BTreeMap<String, String>,
) -> Result<()> {
    let mut current = Some(workdir);
    let mut path = None;
    while let Some(directory) = current {
        let candidate = directory.join("environments.json");
        if candidate.is_file() {
            path = Some(candidate);
            break;
        }
        current = directory.parent();
    }
    let path = path.unwrap_or_else(|| workdir.join("environments.json"));
    if !path.is_file()
        && xpkg
            .dependencies
            .values()
            .any(|dep| dep.provider == "system")
    {
        return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", "system provider 需要工作区 environments.json".to_string());
    }
    if !path.is_file() {
        return Ok(());
    }
    let catalog: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(&path).map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?,
    )
    .map_err(|e| XpkgError::from_io_error("E_BUILD_FAILED", "build", &e))?;
    for (name, dependency) in xpkg
        .dependencies
        .iter()
        .filter(|(_, dep)| dep.provider == "system")
    {
        let requested = dependency.environment.as_deref().unwrap();
        let matches: Vec<_> = catalog["environments"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(key, _)| {
                key.as_str() == requested || key.ends_with(&format!(":{}", requested))
            })
            .collect();
        if matches.len() != 1 {
            return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!("{}: 构建环境 {} 不存在或有歧义", name, requested));
        }
        let definition = matches[0].1;
        let root = definition["build_root"]
            .as_str()
            .or(definition["root"].as_str())
            .unwrap_or("");
        let binding = serde_json::json!({"instance_id": format!("system:{}", name), "target_root": root, "expected_version": dependency.range, "definition": definition});
        crate::install::probe_system_binding(&binding, &BTreeMap::new())
            .map_err(|e| XpkgError::io_categorized("E_BUILD_FAILED", "build", &e, format!("构建环境 {}: {}", name, e)))?;
        let add_dirs = |field: &str, var: &str, env: &mut BTreeMap<String, String>| {
            let values: Vec<String> = definition[field]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .map(|dir| {
                    if Path::new(dir).is_absolute() {
                        dir.to_string()
                    } else {
                        Path::new(root).join(dir).to_string_lossy().to_string()
                    }
                })
                .collect();
            if values.is_empty() {
                return;
            }
            let existing = env.get(var).cloned().unwrap_or_default();
            env.insert(
                var.into(),
                if existing.is_empty() {
                    values.join(":")
                } else {
                    format!("{}:{}", values.join(":"), existing)
                },
            );
        };
        add_dirs("include_dirs", "CPATH", env);
        add_dirs("cmake_prefixes", "CMAKE_PREFIX_PATH", env);
        add_dirs("pkg_config_dirs", "PKG_CONFIG_PATH", env);
        add_dirs("library_dirs", "LIBRARY_PATH", env);
        add_dirs("runtime_library_dirs", "LD_LIBRARY_PATH", env);
        add_dirs("bin_dirs", "PATH", env);
        let pkg_libdir: Vec<String> = definition["pkg_config_dirs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str())
            .map(|dir| {
                if Path::new(dir).is_absolute() {
                    dir.to_string()
                } else {
                    Path::new(root).join(dir).to_string_lossy().to_string()
                }
            })
            .collect();
        if !pkg_libdir.is_empty() {
            env.insert("PKG_CONFIG_LIBDIR".into(), pkg_libdir.join(":"));
        }
        env.insert(
            format!(
                "XPN_ENV_{}_ROOT",
                name.to_ascii_uppercase().replace(['-', '.', '_'], "_")
            ),
            root.into(),
        );
    }
    Ok(())
}

pub struct BuildSelection<'a> {
    pub projects: &'a [PathBuf],
    pub workdir: &'a Path,
    pub output_root: &'a Path,
    pub jobs: Option<usize>,
    pub command: Option<serde_json::Value>,
}

pub fn run_build_selected(selection: &BuildSelection) -> Result<Vec<(PathBuf, PathBuf)>> {
    let projects = selection.projects;
    if projects.is_empty() {
        return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", "冻结的构建项目集合为空".to_string());
    }
    let mut graph_projects = projects.to_vec();
    for dependency in discover_projects(selection.workdir) {
        if !graph_projects.contains(&dependency) {
            graph_projects.push(dependency);
        }
    }
    let mut by_key = BTreeMap::new();
    let mut metadata = BTreeMap::new();
    for project in &graph_projects {
        let xpkg = load_xpkg(&project.join("xpkg.json"))?;
        let key = format!(
            "{}@{}#{}",
            xpkg.name,
            xpkg.version,
            crate::xpkg::default_build_id(&xpkg)
        );
        if by_key.insert(key.clone(), project.clone()).is_some() {
            return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", format!("工作区存在重复构建变体: {}", key));
        }
        metadata.insert(key, xpkg);
    }
    let requested_keys: BTreeSet<String> = projects
        .iter()
        .map(|project| {
            let manifest = load_xpkg(&project.join("xpkg.json"))?;
            Ok(format!(
                "{}@{}#{}",
                manifest.name,
                manifest.version,
                crate::xpkg::default_build_id(&manifest)
            ))
        })
        .collect::<Result<_>>()?;
    let mut deps: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, xpkg) in &metadata {
        let mut requirements = Vec::new();
        for (name, dependency) in &xpkg.dependencies {
            if dependency.provider != "package" {
                continue;
            }
            let mut candidates: Vec<_> = metadata
                .iter()
                .filter(|(_, candidate)| {
                    &candidate.name == name
                        && crate::xpkg::version_satisfies(&candidate.version, &dependency.range)
                })
                .collect();
            candidates.sort_by(|a, b| {
                crate::xpkg::parse_version(&b.1.version)
                    .unwrap_or_default()
                    .cmp(&crate::xpkg::parse_version(&a.1.version).unwrap_or_default())
            });
            let selected = candidates
                .into_iter()
                .find(|(_, candidate)| {
                    dependency
                        .build
                        .as_ref()
                        .is_none_or(|selector| selector.matches_xpkg_selector(candidate))
                })
                .ok_or_else(|| XpkgError::new_categorized("E_BUILD_FAILED", "build", format!("{}: 工作区缺少依赖项目 {}", key, name)))?;
            requirements.push(selected.0.clone());
        }
        deps.insert(key.clone(), requirements);
    }
    let levels = compute_levels(&deps);
    if levels.iter().map(|level| level.len()).sum::<usize>() != deps.len() {
        return crate::xpkg::err_categorized("E_BUILD_FAILED", "build", "源码依赖图有环,无法构建".to_string());
    }
    let total = requested_keys.len();
    let mut stages = Vec::new();
    crate::info!(
        "发现 {} 个构建变体,按依赖序构建({} 层):",
        total,
        levels.len()
    );
    let mut built = 0;
    for layer in levels {
        for key in layer {
            if !requested_keys.contains(&key) {
                continue;
            }
            built += 1;
            crate::info!("\n[{}/{}] {}", built, total, key);
            let source = &by_key[&key];
            if detect_type(source, &metadata[&key]) == "none"
                && !source.join("payload").is_dir()
                && metadata[&key].pkg_type != "meta"
            {
                crate::info!("  跳过(无构建内容且没有 payload/)");
                continue;
            }
            let closure = dependency_closure(&key, &deps);
            let stage = run_build(&BuildOptions {
                source,
                workdir: selection.workdir,
                output_root: selection.output_root,
                jobs: selection.jobs,
                stage_deps: Some(&closure),
                command: selection.command.clone(),
            })?;
            stages.push((source.clone(), stage));
        }
    }
    crate::info!("\n全部构建完成({} 个构建变体)", total);
    Ok(stages)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn colcon_python_version_reads_metadata_via_shebang_interpreter() {
        let dir = tempfile::tempdir().unwrap();
        let interpreter = dir.path().join("python3");
        std::fs::write(&interpreter, "#!/bin/sh\nprintf '0.21.3\n'\n").unwrap();
        std::fs::set_permissions(
            &interpreter,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let colcon = dir.path().join("colcon");
        std::fs::write(
            &colcon,
            format!("#!{}\nimport sys\n", interpreter.display()),
        )
        .unwrap();
        assert_eq!(
            colcon_python_version(colcon.to_str().unwrap()).as_deref(),
            Some("0.21.3")
        );
    }

    #[test]
    fn ros_environment_excludes_ambient_ros_and_ament_variables() {
        let ambient = BTreeMap::from([
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("LANG".to_string(), "C".to_string()),
            ("CC".to_string(), "cc".to_string()),
            ("ROS_DISTRO".to_string(), "humble".to_string()),
            ("ROS_VERSION".to_string(), "2".to_string()),
            ("AMENT_PREFIX_PATH".to_string(), "/opt/ros/humble".to_string()),
            ("COLCON_HOME".to_string(), "/home/user/.colcon".to_string()),
            ("COLCON_PREFIX_PATH".to_string(), "/opt/ros/humble".to_string()),
            ("BASH_ENV".to_string(), "/tmp/ambient.sh".to_string()),
            ("PYTHONPATH".to_string(), "/opt/ros/humble/lib/python3/dist-packages".to_string()),
            ("LD_LIBRARY_PATH".to_string(), "/opt/ros/humble/lib".to_string()),
            ("ROS_PACKAGE_PATH".to_string(), "/opt/ros/humble/share".to_string()),
        ]);
        let env = ros_environment_from(|key| ambient.get(key).cloned());
        assert_eq!(env.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(env.get("LANG").map(String::as_str), Some("C"));
        assert_eq!(env.get("CC").map(String::as_str), Some("cc"));
        for key in [
            "ROS_DISTRO",
            "ROS_VERSION",
            "AMENT_PREFIX_PATH",
            "COLCON_HOME",
            "COLCON_PREFIX_PATH",
            "BASH_ENV",
            "PYTHONPATH",
            "LD_LIBRARY_PATH",
            "ROS_PACKAGE_PATH",
        ] {
            assert!(!env.contains_key(key), "ambient variable leaked into ROS build env: {key}");
        }
    }

    #[test]
    fn tool_identity_falls_back_to_colcon_core_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let interpreter = dir.path().join("python3");
        std::fs::write(&interpreter, "#!/bin/sh\nprintf '0.21.3\\n'\n").unwrap();
        std::fs::set_permissions(
            &interpreter,
            std::fs::Permissions::from_mode(0o755),
        )
        .unwrap();
        let colcon = dir.path().join("colcon");
        std::fs::write(
            &colcon,
            format!(
                "#!{}\nimport sys\nsys.stderr.write('invalid choice: --version\\n')\nsys.exit(2)\n",
                interpreter.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&colcon, std::fs::Permissions::from_mode(0o755)).unwrap();
        let (path, version) = tool_identity(colcon.to_str().unwrap()).unwrap();
        assert_eq!(path, colcon.to_str().unwrap());
        assert_eq!(version, "0.21.3");
    }
}
