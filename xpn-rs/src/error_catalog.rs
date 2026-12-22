//! E-DEC-01：稳定公开错误码目录（code ↔ category ↔ retryable）。
//! 所有 coded_err/ros_error/trust_gate/preflight 及通用 CLI 错误码必须在此登记。

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorCodeSpec {
    pub code: &'static str,
    pub category: &'static str,
    pub retryable: bool,
}

pub const CATALOG: &[ErrorCodeSpec] = &[
    // 通用 / CLI
    spec("operation_incomplete", "transaction_failed", false),
    spec("operation_interrupted", "transaction_failed", false),
    spec("operation_recovered", "transaction_failed", false),
    spec("invalid_argument", "usage", false),
    spec("invalid_command_input", "invalid_document", false),
    // 锁 / 权限 / 授权
    spec("E_LOCK_BUSY", "lock", true),
    spec("E_ACTION_LOCK_BUSY", "lock", false),
    spec("E_PERMISSION_DENIED", "permission", false),
    spec("E_AUTHORIZATION_REQUIRED", "authorization", false),
    // Trust / 签名 / 预检
    spec("E_TRUST_GATE", "trust", false),
    spec("E_TRUSTGATE_REJECT", "trust", false),
    spec("E_TRUST_INSECURE", "trust", false),
    spec("E_PREFLIGHT", "preflight", false),
    // Contract / Plan / Schema / Clock
    spec("E_VERSION_UNSUPPORTED", "invalid_document", false),
    spec("E_PLAN_DIGEST_INVALID", "plan_digest", false),
    spec("E_PLAN_DIGEST_MISMATCH", "plan_digest", false),
    spec("E_PLAN_FILE_SHA256_MISMATCH", "plan_digest", false),
    spec("E_ARTIFACT_OWNER_INVALID", "artifact", false),
    spec("E_BINDING_INVALID", "dependency", false),
    spec("E_OUTPUT_WRITE_FAILED", "graph", false),
    spec("E_CLOCK_UNAVAILABLE", "clock", false),
    spec("E_CLOCK_PRE_EPOCH", "clock", false),
    // 构建环境（ROS/D15）
    spec("E_ROS_DISTRIBUTION_INVALID", "build_environment", false),
    spec("E_ROS_ENVIRONMENT_INVALID", "build_environment", false),
    spec("E_ROS_ENVIRONMENT_MISSING", "build_environment", false),
    spec("E_ROS_OVERLAY_CONFLICT", "build_environment", false),
    spec("E_ROS_OVERLAY_INVALID", "build_environment", false),
    // State / Ownership / Recovery / Transaction
    spec("E_STATE_FIELD_INVALID", "state", false),
    spec("E_STATE_FIELD_MISSING", "state", false),
    spec("E_OPERATION_REFERENCE_INVALID", "state", false),
    spec("E_HISTORY_SEQ_INVALID", "history", false),
    spec("E_OWNERSHIP_INDEX_MISSING", "state", false),
    spec("E_RECOVERY_SNAPSHOT_INVALID", "recovery", false),
    // History / Transition / D-UR
    spec("E_HISTORY_MATERIAL_CORRUPT", "history", false),
    spec("E_HISTORY_MATERIAL_MISSING", "history", false),
    spec("E_HISTORY_UNRESOLVABLE", "history", false),
    spec("E_HISTORY_STATE_MISMATCH", "history", false),
    spec("E_TRANSITION_PATH_OCCUPIED", "transition", false),
    // 模块级业务失败码（统一类型化构造，覆盖非显式 coded_err 路径）
    spec("E_ACTION_FAILED", "action", false),
    spec("E_APPLY_FAILED", "apply", false),
    spec("E_FILESYSTEM_FAILED", "filesystem", false),
    spec("E_BUILD_FAILED", "build", false),
    spec("E_BUNDLE_FAILED", "bundle", false),
    spec("E_CONTRACT_INVALID", "contract", false),
    spec("E_CREATE_FAILED", "create", false),
    spec("E_DEB_FAILED", "deb", false),
    spec("E_PLAN_INVALID", "plan", false),
    spec("E_GRAPH_FAILED", "graph", false),
    spec("E_IDENTITY_INVALID", "identity", false),
    spec("E_INDEX_INVALID", "index", false),
    spec("E_INSTALL_FAILED", "install", false),
    spec("E_LOCK_FAILED", "lock", false),
    spec("E_OWNERSHIP_INVALID", "state", false),
    spec("E_PACK_FAILED", "pack", false),
    spec("E_PATH_INVALID", "path", false),
    spec("E_PREFLIGHT_FAILED", "preflight", false),
    spec("E_PROFILE_INVALID", "profile", false),
    spec("E_RANGE_INVALID", "range", false),
    spec("E_RESOLVE_FAILED", "resolve", false),
    spec("E_SIGN_FAILED", "trust", false),
    spec("E_STAGE_INVALID", "stage", false),
    spec("E_STATE_FAILED", "state", false),
    spec("E_STRATEGY_FAILED", "strategy", false),
    spec("E_TRANSACTION_FAILED", "transaction", false),
    spec("E_TRANSITION_FAILED", "transition", false),
    spec("E_TRUSTGATE_FAILED", "trust", false),
    spec("E_XPKG_INVALID", "invalid_document", false),
];

const fn spec(
    code: &'static str,
    category: &'static str,
    retryable: bool,
) -> ErrorCodeSpec {
    ErrorCodeSpec {
        code,
        category,
        retryable,
    }
}

pub fn lookup(code: &str) -> Option<&'static ErrorCodeSpec> {
    CATALOG.iter().find(|entry| entry.code == code)
}


