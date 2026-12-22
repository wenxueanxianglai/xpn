//! D-UR-03..09：基于线性 Action Chain 的全量重算与 Desired/Actual Transition 执行器。
//!
//! 约束：
//! - 无 REDO / redo_stack / Action Graph；
//! - 旧历史（缺 plan.json / result.outputs.action_chain）严格拒绝（D-UR-02 A）；
//! - 从链起点按 active base 重算全部 Desired（含 release/profile/strategy_history/
//!   environments catalog/baseline），Desired 与实际安装状态 diff 后统一经 Transaction 执行；
//! - 受管对象漂移按目标全量对账，未记账外部对象占用目标路径 fail-closed。

use crate::action::operation_id;
use crate::contract::{Contract, Directory, HookSpec, PackageSpec};
use crate::deployment_plan::{
    Action as PlanAction, ActionPreconditions, DependencyRef, Plan, PlanDirectory,
    PlanEntry, Platform, Preconditions,
};
use crate::state::{PkgInfo, State, StateDb};
use crate::xpkg::{self, Result, XpkgError};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use self::validate::Authorization;
use std::sync::Arc;

const EMPTY_SHA256: &str =
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

fn corrupt(message: String) -> XpkgError {
    xpkg::coded_err("E_HISTORY_MATERIAL_CORRUPT", "history", None, message)
}

fn missing(message: String) -> XpkgError {
    xpkg::coded_err("E_HISTORY_MATERIAL_MISSING", "history", None, message)
}

fn unresolved(message: String) -> XpkgError {
    xpkg::coded_err("E_HISTORY_UNRESOLVABLE", "history", None, message)
}

fn occupied(path: &str, message: String) -> XpkgError {
    xpkg::coded_err(
        "E_TRANSITION_PATH_OCCUPIED",
        "transition",
        Some(path),
        message,
    )
}

fn read_json(path: &Path) -> Result<Value> {
    crate::action::read_json(path)
}

fn sha256_text(value: &str) -> String {
    xpkg::sha256_bytes(value.as_bytes())
}

fn sha256_file_hex(path: &Path) -> Result<String> {
    xpkg::sha256_file(path)
}

#[derive(Clone)]
#[allow(dead_code)]
struct ChainNode {
    id: String,
    seq: u64,
    dir: PathBuf,
    plan_command: String,
    node_type: String,
    has_effect: bool,
    effect_kinds: Vec<String>,
    metadata_only: bool,
    lightweight_noop: bool,
    is_base: bool,
    is_undo: bool,
    undo_of: Option<String>,
    completed: Vec<String>,
    plan: Value,
    result: Value,
    state_before: State,
    state_after: State,
    /// 该节点在 result.outputs.action_chain 中记录的实际 broken 授权集合。
    authorized_affected: Vec<String>,
}

#[derive(Clone)]
struct PackageMaterial {
    path: PathBuf,
    sha256: String,
}

#[derive(Clone)]
#[allow(dead_code)]
struct InstallMaterial {
    contract: Contract,
    contract_sha256: String,
    profile_json: Value,
    lock_json: Value,
    env_json: Option<Value>,
    packages: BTreeMap<String, PackageMaterial>,
    packages_by_name: BTreeMap<String, String>,
    state_after: State,
    scope: Option<String>,
}

#[allow(dead_code)]
struct RemoveMaterial {
    plan: Plan,
    targets: BTreeSet<String>,
}

#[derive(Clone)]
#[allow(dead_code)]
struct ContentSpec {
    instance_id: String,
    package_path: PathBuf,
    package_sha256: String,
    member: String,
    substitute: bool,
    logical_prefix: String,
    physical_prefix: String,
    expected_staged_sha: Option<String>,
    expected_final_sha: Option<String>,
    mtime: i64,
}

#[derive(Clone)]
#[allow(dead_code)]
struct DesiredObject {
    physical: String,
    kind: String,
    sha256: String,
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    mtime: i64,
    target: Option<String>,
    content: Option<ContentSpec>,
    conffile: bool,
    owner: String,
    relative: String,
    logical_prefix: String,
    physical_prefix: String,
}

#[derive(Clone)]
struct DesiredInstance {
    instance_id: String,
    spec: PackageSpec,
    pkg_info: PkgInfo,
    base_seq: u64,
    order_index: usize,
    logical_prefix: String,
    physical_prefix: String,
    entries: Vec<crate::contract::Entry>,
    directories: Vec<Directory>,
    conffiles: Vec<String>,
    hooks: Vec<HookSpec>,
    material: Arc<InstallMaterial>,
    node_dir: PathBuf,
}

struct Desired {
    state: State,
    objects: BTreeMap<String, DesiredObject>,
    ledgers: BTreeMap<String, Value>,
    hooks: BTreeMap<String, Vec<u8>>,
    hook_dirs: BTreeSet<String>,
    catalog: BTreeMap<String, Value>,
    catalog_touched: bool,
    instances: BTreeMap<String, DesiredInstance>,
}


struct Transition {
    current_state: State,
    desired: Desired,
    authorization: Authorization,
    target_id: String,
    active_chain: Vec<String>,
    new_active_chain: Vec<String>,
    index: Value,
    plan: Plan,
    wires: Vec<DesiredObject>, // desired objects needing create/update
    removals: Vec<String>,     // managed paths needing removal (files/links/dirs mixed; execution sorts)
    affected_instances: Vec<String>,
    external_reused_dirs: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoveCaller {
    Cli,
    Apply,
}

pub(crate) struct RemoveClassification {
    pub removed: Vec<String>,
    pub kept: Vec<String>,
    pub directories: Vec<String>,
}

pub(crate) struct RemoveExecutionInput {
    pub plan: Plan,
    pub state: State,
    pub targets: BTreeSet<String>,
    pub ordered: Vec<String>,
    pub classifications: BTreeMap<String, RemoveClassification>,
    pub purge_conffiles: bool,
    pub force: bool,
    pub caller: RemoveCaller,
    pub command: Option<Value>,
    pub signature: Option<Value>,
}

pub(crate) struct RemoveInstanceOutcome {
    pub removed: Vec<String>,
    pub kept: Vec<String>,
    pub external_effects: Vec<Value>,
}

pub(crate) struct RemoveExecutionOutcome {
    pub removed: Vec<String>,
    pub kept: Vec<String>,
    pub external_effects: Vec<Value>,
    pub by_instance: BTreeMap<String, RemoveInstanceOutcome>,
}

struct RemoveHookSpec {
    instance_id: String,
    name: String,
    version: String,
    prefix_arg: String,
    hook_dir: PathBuf,
    prune_root: PathBuf,
    prune_prefix: String,
    is_deb: bool,
}

struct RemoveExecutionMode {
    targets: BTreeSet<String>,
    ordered: Vec<String>,
    classifications: BTreeMap<String, RemoveClassification>,
    purge_conffiles: bool,
    force: bool,
    caller: RemoveCaller,
    signature: Option<Value>,
    hook_specs: Vec<RemoveHookSpec>,
    effects: BTreeMap<String, Vec<Value>>,
}

fn path_lstat(path: &Path) -> Option<std::fs::Metadata> {
    std::fs::symlink_metadata(path).ok()
}

fn attrs_match_meta(meta: &std::fs::Metadata, object: &DesiredObject) -> bool {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    (meta.permissions().mode() & 0o7777) as u32 == object.mode
        && meta.uid() == object.uid
        && meta.gid() == object.gid
}

fn object_needs_write(path: &Path, object: &DesiredObject) -> Result<bool> {
    Ok(match path_lstat(path) {
        None => true,
        Some(meta) => match object.kind.as_str() {
            "file" => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    true
                } else {
                    let digest = sha256_file_hex(path)?;
                    digest != object.sha256 || !attrs_match_meta(&meta, object)
                }
            }
            "link" => {
                if !meta.file_type().is_symlink() {
                    true
                } else {
                    let target = std::fs::read_link(path)
                        .map_err(|e| XpkgError::io_categorized("E_TRANSITION_FAILED", "transition", &e, format!("无法读取链接 {}: {}", object.physical, e)))?
                        .to_string_lossy()
                        .to_string();
                    Some(target) != object.target
                }
            }
            "dir" => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    true
                } else if object.relative == "/" {
                    false
                } else {
                    !attrs_match_meta(&meta, object)
                }
            }
            _ => true,
        },
    })
}


mod chain;
mod desired;
mod execute;
mod plan;
mod validate;

pub(crate) use execute::{execute_remove_transition, plan_undo_at, undo_last};
