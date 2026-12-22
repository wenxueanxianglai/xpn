//! O2-01：持久化写入统一协调层（内部 API，不改变磁盘格式）。
//!
//! 所有业务模块对 installed-state / file-ledger / ownership index / environments
//! 的写入统一经由本模块委托给既有 state/ownership/action 安全写入口。

use crate::state::{State, StateDb};
use crate::xpkg::Result;
use serde_json::{json, Value};

pub fn save_state(db: &StateDb, state: &State) -> Result<()> {
    db.save(state)
}

pub fn save_ledger_ref(db: &StateDb, instance_id: &str, ledger: &Value) -> Result<()> {
    db.save_files_db(instance_id, ledger)
}

pub fn remove_ledger(db: &StateDb, instance_id: &str) -> Result<()> {
    db.remove_files_db(instance_id)
}

pub fn save_ownership_index(db: &StateDb, index: &Value) -> Result<()> {
    crate::ownership::save_index(db, index)
}

pub fn save_environments_catalog(db: &StateDb, catalog: &Value) -> Result<()> {
    crate::action::write_json_atomic(&db.dir.join("environments.json"), catalog)
}

/// 计算并写入 file-ledger `ledger_sha256`，返回摘要（避免调用方重复计算）。
pub fn finalize_ledger_digest(ledger: &mut Value) -> String {
    let digest = crate::state::ledger_digest(ledger);
    ledger["ledger_sha256"] = json!(digest);
    digest
}
