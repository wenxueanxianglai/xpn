use crate::index::IndexEntry;
use crate::profile::{physical_path, physical_prefix, Profile};
use crate::xpkg::{instance_payload_path, Result};
use std::collections::BTreeMap;
use std::path::Path;

/// 介质路径投影：仅用于 bundle 阶段检测同一介质内的路径所有者冲突，
/// 不是可执行部署计划（可执行计划见 deployment_plan::Plan）。
pub struct MediaPathProjection {
    pub instance_id: String,
    pub paths: Vec<String>,
}

impl MediaPathProjection {
    pub fn from_entries(
        entries: &[(String, IndexEntry)],
        profile: &Profile,
        install_root: &Path,
        hashes: &BTreeMap<String, serde_json::Value>,
    ) -> Result<Vec<MediaPathProjection>> {
        let mut projections = Vec::new();
        for (instance_id, entry) in entries {
            let logical_prefix =
                profile.prefix_for_instance(instance_id, &entry.name, &entry.pkg_type);
            let _physical = physical_prefix(install_root, &logical_prefix)?;
            let mut paths = Vec::new();
            for (relative, _) in hashes[instance_id]["files"]
                .as_object()
                .into_iter()
                .flatten()
                .chain(
                    hashes[instance_id]["links"]
                        .as_object()
                        .into_iter()
                        .flatten(),
                )
            {
                let relative = instance_payload_path(instance_id, relative)?;
                paths.push(
                    physical_path(install_root, &logical_prefix, &relative)?
                        .to_string_lossy()
                        .to_string(),
                );
            }
            projections.push(MediaPathProjection {
                instance_id: instance_id.clone(),
                paths,
            });
        }
        Ok(projections)
    }
}
