//! xpn create:六类项目脚手架(与 Python 版模板一致)。

use crate::xpkg::Result;
use serde_json::json;
use std::path::{Path, PathBuf};

pub const PROJECT_TYPES: [&str; 6] = [
    "shared_library",
    "static_library",
    "executable",
    "ros",
    "resource",
    "meta",
];

fn write(path: &Path, content: &str) -> Result<()> {
    std::fs::create_dir_all(path.parent().unwrap())
        .map_err(|e| crate::xpkg::XpkgError::from_io_error("E_CREATE_FAILED", "create", &e))?;
    std::fs::write(path, content).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_CREATE_FAILED", "create", &e))?;
    crate::info!("  创建: {}", path.display());
    Ok(())
}

fn xpkg_json(
    name: &str,
    codename: &str,
    ptype: &str,
    deps: Option<serde_json::Value>,
    prereq: Option<serde_json::Value>,
) -> String {
    // 不写 install_prefix:部署布局由 bundle/install 的 profile 决定
    let mut x = json!({
        "spec": "xpn/4", "name": name, "version": "0.1.0",
        "codename": codename, "type": "xpkg", "pkg_type": ptype,
        "description": format!("{} {}", name, ptype),
    });
    if let Some(d) = deps {
        x["dependencies"] = d;
    }
    if let Some(p) = prereq {
        x["prerequisites"] = p;
    }
    if ptype == "ros" {
        x["build"] = json!({
            "system": "colcon",
            "build_type": "release",
            "linkage": "shared",
            "ros": {"distribution": "humble", "overlays": []},
        });
    }
    serde_json::to_string_pretty(&x).unwrap() + "\n"
}

pub fn run_create(
    name: &str,
    ptype: &str,
    path: Option<&Path>,
    codename: &str,
    git: bool,
) -> Result<PathBuf> {
    if !PROJECT_TYPES.contains(&ptype) {
        return crate::xpkg::err_categorized("E_CREATE_FAILED", "create", format!(
            "未知项目类型: {}(可选 {})",
            ptype,
            PROJECT_TYPES.join(" / ")
        ));
    }
    let name_re = regex::Regex::new(r"^[a-z0-9][a-z0-9._-]*$").unwrap();
    if !name_re.is_match(name) {
        return crate::xpkg::err_categorized("E_CREATE_FAILED", "create", format!(
            "项目名非法: {:?}(须为小写字母/数字开头,可含 ._-)",
            name
        ));
    }
    let codename_re = regex::Regex::new(r"^[a-z][a-z0-9-]*$").unwrap();
    if !codename_re.is_match(codename) {
        return crate::xpkg::err_categorized("E_CREATE_FAILED", "create", format!("codename 非法: {:?}", codename));
    }
    let base = path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::env::current_dir().unwrap());
    let destination = base.join(name);
    if destination.exists()
        && destination
            .read_dir()
            .map(|mut d| d.next().is_some())
            .unwrap_or(false)
    {
        return crate::xpkg::err_categorized("E_CREATE_FAILED", "create", format!("目录已存在且非空: {}", destination.display()));
    }
    std::fs::create_dir_all(&base).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_CREATE_FAILED", "create", &e))?;
    let staging = tempfile::tempdir_in(&base).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_CREATE_FAILED", "create", &e))?;
    let dest = staging.path().join(name);
    std::fs::create_dir_all(&dest).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_CREATE_FAILED", "create", &e))?;
    let stem = name.replace(['-', '.'], "_");

    match ptype {
        "shared_library" | "static_library" => {
            let (kind, dest_kind) = if ptype == "shared_library" {
                ("SHARED", "LIBRARY")
            } else {
                ("STATIC", "ARCHIVE")
            };
            write(
                &dest.join("xpkg.json"),
                &xpkg_json(name, codename, ptype, None, None),
            )?;
            write(&dest.join("CMakeLists.txt"), &format!(
                "cmake_minimum_required(VERSION 3.16)\nproject({} VERSION 0.1.0)\n\n\
                 add_library({} {} src/{}.cpp)\n\
                 target_include_directories({} PUBLIC\n  $<BUILD_INTERFACE:${{CMAKE_CURRENT_SOURCE_DIR}}/include>\n  $<INSTALL_INTERFACE:include>)\n\n\
                 install(TARGETS {} {} DESTINATION lib)\ninstall(DIRECTORY include/ DESTINATION include)\n",
                name, stem, kind, stem, stem, stem, dest_kind))?;
            write(&dest.join("include").join(name).join(format!("{}.h", stem)),
                  &format!("#pragma once\n\nnamespace {} {{\n\nconst char* greet();\n\n}}  // namespace {}\n", stem, stem))?;
            write(&dest.join("src").join(format!("{}.cpp", stem)), &format!(
                "#include \"{}/{}.h\"\n\nnamespace {} {{\n\nconst char* greet() {{ return \"hello from {}\"; }}\n\n}}  // namespace {}\n",
                name, stem, stem, name, stem))?;
        }
        "executable" => {
            write(
                &dest.join("xpkg.json"),
                &xpkg_json(name, codename, ptype, None, None),
            )?;
            write(
                &dest.join("CMakeLists.txt"),
                &format!(
                    "cmake_minimum_required(VERSION 3.16)\nproject({} VERSION 0.1.0)\n\n\
                 add_executable({} src/main.cpp)\n\n\
                 # executable 默认装到前缀根(如 <rootdir>/sbin/<name>)\n\
                 install(TARGETS {} RUNTIME DESTINATION .)\n",
                    name, stem, stem
                ),
            )?;
            write(&dest.join("src").join("main.cpp"), &format!(
                "#include <cstdio>\n\nint main() {{\n  std::puts(\"hello from {}\");\n  return 0;\n}}\n",
                name))?;
        }
        "ros" => {
            write(
                &dest.join("xpkg.json"),
                &xpkg_json(
                    name,
                    codename,
                    ptype,
                    None,
                    Some(json!({"ros": "humble", "ros-humble-rclcpp": ""})),
                ),
            )?;
            write(&dest.join("CMakeLists.txt"), &format!(
                "cmake_minimum_required(VERSION 3.16)\nproject({})\n\n\
                 find_package(ament_cmake REQUIRED)\nfind_package(rclcpp REQUIRED)\n\n\
                 add_executable({}_node src/main.cpp)\nament_target_dependencies({}_node rclcpp)\n\n\
                 install(TARGETS {}_node RUNTIME DESTINATION lib/${{PROJECT_NAME}})\n\nament_package()\n",
                name, name, name, name))?;
            write(&dest.join("package.xml"), &format!(
                "<?xml version=\"1.0\"?>\n<package format=\"3\">\n  <name>{}</name>\n  <version>0.1.0</version>\n  <description>{} node</description>\n  <maintainer email=\"dev@localhost.localdomain\">dev</maintainer>\n  <license>Proprietary</license>\n\n  <buildtool_depend>ament_cmake</buildtool_depend>\n  <depend>rclcpp</depend>\n\n  <export>\n    <build_type>ament_cmake</build_type>\n  </export>\n</package>\n",
                name, name))?;
            let cls: String = name
                .split(['.', '_', '-'])
                .map(|p| {
                    let mut c = p.chars();
                    match c.next() {
                        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
                        None => String::new(),
                    }
                })
                .collect();
            write(&dest.join("src").join("main.cpp"), &format!(
                "#include <chrono>\n#include <rclcpp/rclcpp.hpp>\n\nusing namespace std::chrono_literals;\n\n\
                 class {}Node : public rclcpp::Node {{\n public:\n  {}Node() : Node(\"{}\") {{\n    timer_ = create_wall_timer(1s, [this]() {{\n      RCLCPP_INFO(get_logger(), \"hello from {}\");\n    }});\n  }}\n\n private:\n  rclcpp::TimerBase::SharedPtr timer_;\n}};\n\n\
                 int main(int argc, char** argv) {{\n  rclcpp::init(argc, argv);\n  rclcpp::spin(std::make_shared<{}Node>());\n  rclcpp::shutdown();\n  return 0;\n}}\n",
                cls, cls, name, name, cls))?;
        }
        "resource" => {
            write(
                &dest.join("xpkg.json"),
                &xpkg_json(name, codename, ptype, None, None),
            )?;
            write(
                &dest
                    .join("payload")
                    .join("share")
                    .join(name)
                    .join("README.md"),
                &format!(
                    "# {} 资源包\n\n把要发布的资源文件放进 payload/(相对安装前缀)。\n",
                    name
                ),
            )?;
        }
        "meta" => {
            write(
                &dest.join("xpkg.json"),
                &xpkg_json(name, codename, ptype, Some(json!({})), None),
            )?;
        }
        _ => unreachable!(),
    }

    write(
        &dest.join(".gitignore"),
        "xpn_out/\nbuild/\ninstall/\nlog/\n",
    )?;
    if git {
        for args in [["init", "-q"], ["add", "-A"]] {
            let status = std::process::Command::new("git")
                .args(args)
                .current_dir(&dest)
                .status()
                .map_err(|e| crate::xpkg::XpkgError::io_categorized("E_CREATE_FAILED", "create", &e, format!("无法执行 git: {}", e)))?;
            if !status.success() {
                return crate::xpkg::err_categorized("E_CREATE_FAILED", "create", format!("git {} 执行失败", args.join(" ")));
            }
        }
    }
    if destination.exists() {
        if destination
            .read_dir()
            .map_err(|e| crate::xpkg::XpkgError::from_io_error("E_CREATE_FAILED", "create", &e))?
            .next()
            .is_some()
        {
            return crate::xpkg::err_categorized("E_CREATE_FAILED", "create", format!("目录已存在且非空: {}", destination.display()));
        }
        std::fs::remove_dir(&destination).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_CREATE_FAILED", "create", &e))?;
    }
    std::fs::rename(&dest, &destination).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_CREATE_FAILED", "create", &e))?;

    crate::info!("\n项目已创建: {} (type={})", destination.display(), ptype);
    match ptype {
        "resource" | "meta" => {
            crate::info!("下一步(无需构建,直接打包):");
            crate::info!("  xpn pack --in {} --arch amd64", destination.display());
        }
        _ => {
            crate::info!("下一步(编译到 stage 并打包):");
            crate::info!("  xpn build --in {}", destination.display());
            crate::info!("  xpn pack --in {} --arch amd64", destination.display());
        }
    }
    Ok(destination)
}
