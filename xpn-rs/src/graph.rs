use crate::pack::discover_projects;
use crate::resolve::load_index;
use crate::xpkg::{load_xpkg, Result};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub fn compute_levels(deps: &BTreeMap<String, Vec<String>>) -> Vec<Vec<String>> {
    let mut remaining: BTreeMap<String, Vec<String>> = deps
        .iter()
        .map(|(key, values)| {
            (
                key.clone(),
                values
                    .iter()
                    .filter(|value| deps.contains_key(*value))
                    .cloned()
                    .collect(),
            )
        })
        .collect();
    let mut levels = Vec::new();
    while !remaining.is_empty() {
        let layer: Vec<String> = remaining
            .iter()
            .filter(|(_, values)| values.is_empty())
            .map(|(name, _)| name.clone())
            .collect();
        if layer.is_empty() {
            break;
        }
        for name in &layer {
            remaining.remove(name);
        }
        for values in remaining.values_mut() {
            values.retain(|value| !layer.contains(value));
        }
        levels.push(layer);
    }
    levels
}

fn absolute_normalized(path: &Path) -> String {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(path)
    };
    crate::pathguard::normalize_absolute(&absolute)
        .unwrap_or(absolute)
        .to_string_lossy()
        .to_string()
}

pub fn graph_value_with_exports(
    deps: &BTreeMap<String, Vec<String>>,
    dot: Option<&Path>,
    png: Option<&Path>,
) -> Result<Value> {
    let order: Vec<String> = compute_levels(deps).into_iter().flatten().collect();
    let nodes: Vec<Value> = deps
        .iter()
        .map(|(id, dependencies)| json!({"id": id, "dependencies": dependencies}))
        .collect();
    let edges: Vec<Value> = deps
        .iter()
        .flat_map(|(id, dependencies)| {
            dependencies
                .iter()
                .map(|dependency| json!({"from": dependency, "to": id}))
                .collect::<Vec<_>>()
        })
        .collect();
    let mut value = json!({
        "spec": crate::xpkg::SPEC_VERSION,
        "type": "dependency-graph",
        "nodes": nodes,
        "edges": edges,
        "order": order,
    });
    if let Some(path) = dot {
        value["dot"] = json!(absolute_normalized(path));
    }
    if let Some(path) = png {
        value["png"] = json!(absolute_normalized(path));
    }
    Ok(value)
}

pub fn print_graph(deps: &BTreeMap<String, Vec<String>>) {
    let levels = compute_levels(deps);
    for (index, layer) in levels.iter().enumerate() {
        crate::info!("L{}:", index);
        for name in layer {
            let requirements = &deps[name];
            if requirements.is_empty() {
                crate::info!("  {}", name);
            } else {
                crate::info!("  {}  <-  {}", name, requirements.join(", "));
            }
        }
    }
    let edges: usize = deps.values().map(|values| values.len()).sum();
    let covered = levels.iter().map(|level| level.len()).sum::<usize>();
    if covered != deps.len() {
        crate::info!("\n共 {} 个包,{} 条依赖边,有环!", deps.len(), edges);
    } else {
        crate::info!("\n共 {} 个包,{} 条依赖边,无环", deps.len(), edges);
    }
}

fn deps_from_sources(source: &Path) -> Result<BTreeMap<String, Vec<String>>> {
    let mut deps = BTreeMap::new();
    for project in discover_projects(source) {
        let manifest = load_xpkg(&project.join("xpkg.json"))?;
        deps.insert(
            manifest.name,
            manifest.dependencies.keys().cloned().collect(),
        );
    }
    Ok(deps)
}

fn deps_from_media(media: &Path) -> Result<BTreeMap<String, Vec<String>>> {
    let index = load_index(media)?;
    let mut deps = BTreeMap::new();
    if let Some(packages) = index["packages"].as_array() {
        for package in packages {
            let name = package["name"].as_str().unwrap_or("").to_string();
            let requirements = package["dependencies"]
                .as_object()
                .map(|object| object.keys().cloned().collect())
                .unwrap_or_default();
            deps.insert(name, requirements);
        }
    }
    Ok(deps)
}

pub fn export_graph(
    deps: &BTreeMap<String, Vec<String>>,
    dot: Option<&Path>,
    png: Option<&Path>,
) -> Result<()> {
    if dot.is_none() && png.is_none() {
        return Ok(());
    }
    let first = dot.or(png).unwrap();
    let parent = first.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent).map_err(|error| crate::xpkg::XpkgError::from_io_error("E_GRAPH_FAILED", "graph", &error))?;
    let work =
        tempfile::tempdir_in(parent).map_err(|error| crate::xpkg::XpkgError::from_io_error("E_GRAPH_FAILED", "graph", &error))?;
    let dot_temp = work.path().join("input.dot");
    let mut text = String::from("digraph xpn {\n");
    for name in deps.keys() {
        text.push_str(&format!("  \"{}\";\n", name));
    }
    for (name, requirements) in deps {
        for dependency in requirements {
            text.push_str(&format!("  \"{}\" -> \"{}\";\n", dependency, name));
        }
    }
    text.push_str("}\n");
    std::fs::write(&dot_temp, text).map_err(|error| crate::xpkg::XpkgError::from_io_error("E_GRAPH_FAILED", "graph", &error))?;
    let mut files = Vec::new();
    if let Some(path) = dot {
        files.push((dot_temp.clone(), path.to_path_buf()));
    }
    if let Some(path) = png {
        let png_temp = work.path().join("output.png");
        let status = std::process::Command::new("dot")
            .arg("-Tpng")
            .arg(&dot_temp)
            .arg("-o")
            .arg(&png_temp)
            .status()
            .map_err(|error| crate::xpkg::XpkgError::io_categorized("E_GRAPH_FAILED", "graph", &error, format!("无法执行 graphviz dot: {}", error)))?;
        if !status.success() {
            return crate::xpkg::err_categorized("E_GRAPH_FAILED", "graph", "graphviz PNG 渲染失败".to_string());
        }
        files.push((png_temp, path.to_path_buf()));
    }
    crate::action::publish(&files)?;
    if let Some(path) = dot {
        crate::info!("  已生成: {}", path.display());
    }
    if let Some(path) = png {
        crate::info!("  已生成: {}", path.display());
    }
    Ok(())
}

pub fn run_graph(source: Option<&Path>, dot: Option<&Path>, png: Option<&Path>) -> Result<Value> {
    let source = source.ok_or_else(|| {
        crate::xpkg::XpkgError::new_categorized("E_GRAPH_FAILED", "graph", "需要介质目录/源码目录,或使用 installed 查看已装 DAG".to_string())
    })?;
    let deps = if source.join("xp_index.json").is_file() {
        deps_from_media(source)?
    } else if source.is_dir() {
        deps_from_sources(source)?
    } else {
        return crate::xpkg::err_categorized("E_GRAPH_FAILED", "graph", format!(
            "输入既不是介质目录也不是源码目录: {}",
            source.display()
        ));
    };
    export_graph(&deps, dot, png)?;
    let value = graph_value_with_exports(&deps, dot, png)?;
    if !crate::log::machine() {
        if deps.is_empty() {
            crate::info!("(无包)");
        } else {
            print_graph(&deps);
        }
    }
    Ok(value)
}
