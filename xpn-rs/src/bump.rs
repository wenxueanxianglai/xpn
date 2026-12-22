//! xpn bump:升版(xpkg.json 唯一来源,ros 同步 package.xml)。

use crate::xpkg::{load_xpkg, parse_version, Result};
use std::path::Path;

pub fn run_bump(source: &Path, part: Option<&str>, set_version: Option<&str>) -> Result<()> {
    let xpkg_path = source.join("xpkg.json");
    let mut xpkg = load_xpkg(&xpkg_path)?;
    let old = xpkg.version.clone();
    let new = match set_version {
        Some(v) => {
            parse_version(v)?;
            v.to_string()
        }
        None => {
            let part = part.unwrap_or("patch");
            let (mut major, mut minor, mut patch) = parse_version(&old)?;
            match part {
                "patch" => patch += 1,
                "minor" => {
                    minor += 1;
                    patch = 0;
                }
                "major" => {
                    major += 1;
                    minor = 0;
                    patch = 0;
                }
                _ => return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", format!("--part 只能是 patch|minor|major: {}", part)),
            }
            format!("{}.{}.{}", major, minor, patch)
        }
    };
    xpkg.version = new.clone();
    let pkg_xml = source.join("package.xml");
    if xpkg.pkg_type == "ros" && !pkg_xml.exists() {
        return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "ROS 项目缺少 package.xml，无法同步版本".to_string());
    }
    let xml_update = if pkg_xml.exists() {
        let text =
            std::fs::read_to_string(&pkg_xml).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        let re = regex::Regex::new(r"(?s)<version>.*?</version>").unwrap();
        if re.find_iter(&text).count() != 1 {
            return crate::xpkg::err_categorized("E_XPKG_INVALID", "invalid_document", "package.xml 必须恰好包含一个 <version> 元素".to_string());
        }
        let replaced = re
            .replace(&text, format!("<version>{}</version>", new))
            .to_string();
        if replaced != text {
            Some(replaced)
        } else {
            None
        }
    } else {
        None
    };
    let work = tempfile::tempdir_in(source).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    let xpkg_temp = work.path().join("xpkg.json");
    std::fs::write(
        &xpkg_temp,
        serde_json::to_string_pretty(&xpkg).unwrap() + "\n",
    )
    .map_err(|e| crate::xpkg::XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
    let mut files = vec![(xpkg_temp, xpkg_path)];
    if let Some(replaced) = xml_update {
        let temp = work.path().join("package.xml");
        std::fs::write(&temp, replaced).map_err(|e| crate::xpkg::XpkgError::from_io_error("E_XPKG_INVALID", "invalid_document", &e))?;
        files.push((temp, pkg_xml));
    }
    crate::action::publish(&files)?;
    crate::info!("  {}: {} → {}", xpkg.name, old, new);
    if files.len() == 2 {
        crate::info!("  已同步 package.xml");
    }
    Ok(())
}
