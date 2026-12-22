use clap::{Arg, ArgAction, ArgMatches, Command as ClapCommand};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CommandError {
    pub code: String,
    pub category: String,
    pub message: String,
    pub exit_code: i32,
    pub field: Option<String>,
    pub detail: Option<String>,
    pub retryable: bool,
}

impl CommandError {
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            code: "invalid_argument".to_string(),
            category: "usage".to_string(),
            message: message.into(),
            exit_code: 2,
            field: None,
            detail: None,
            retryable: false,
        }
    }

    pub fn domain(message: impl Into<String>) -> Self {
        Self {
            code: "invalid_command_input".to_string(),
            category: "invalid_document".to_string(),
            message: message.into(),
            exit_code: 1,
            field: None,
            detail: None,
            retryable: false,
        }
    }

    pub fn field(mut self, field: &str) -> Self {
        self.field = Some(field.to_string());
        self
    }
}

impl From<crate::xpkg::XpkgError> for CommandError {
    fn from(error: crate::xpkg::XpkgError) -> Self {
        Self {
            code: error.code,
            category: error.category,
            message: error.message,
            exit_code: 1,
            field: error.field,
            detail: error.detail,
            retryable: error.retryable,
        }
    }
}

pub type Result<T> = std::result::Result<T, CommandError>;

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    String,
    Path,
    Integer,
    Bool,
    Enum(&'static [&'static str], &'static [&'static str]),
}

pub(crate) struct Field {
    name: &'static str,
    kind: Kind,
    list: bool,
    default: &'static str,
    required: bool,
    help: &'static str,
}

const fn string(
    name: &'static str,
    default: &'static str,
    required: bool,
    help: &'static str,
) -> Field {
    Field {
        name,
        kind: Kind::String,
        list: false,
        default,
        required,
        help,
    }
}
const fn path(name: &'static str, required: bool, help: &'static str) -> Field {
    Field {
        name,
        kind: Kind::Path,
        list: false,
        default: "null",
        required,
        help,
    }
}
const fn paths(name: &'static str, help: &'static str) -> Field {
    Field {
        name,
        kind: Kind::Path,
        list: true,
        default: "[]",
        required: false,
        help,
    }
}
const fn strings(name: &'static str, help: &'static str) -> Field {
    Field {
        name,
        kind: Kind::String,
        list: true,
        default: "[]",
        required: false,
        help,
    }
}
const fn boolean(name: &'static str, help: &'static str) -> Field {
    Field {
        name,
        kind: Kind::Bool,
        list: false,
        default: "false",
        required: false,
        help,
    }
}
const fn integer(name: &'static str, help: &'static str) -> Field {
    Field {
        name,
        kind: Kind::Integer,
        list: false,
        default: "null",
        required: false,
        help,
    }
}
const fn enumeration(
    name: &'static str,
    default: &'static str,
    raw: &'static [&'static str],
    effective: &'static [&'static str],
    help: &'static str,
) -> Field {
    Field {
        name,
        kind: Kind::Enum(raw, effective),
        list: false,
        default,
        required: true,
        help,
    }
}

const EFFECTIVE: Field = boolean("effective", "输入已经冻结；只校验，不重新自动发现");
const INPUT: Field = path("in", false, "主要输入路径");
const OUTPUT: Field = path("out", false, "主要输出路径");
const INSTALL_ROOT: Field = path(
    "install_root",
    false,
    "目标安装根；check --installed 必须显式提供",
);
const IN_PROFILE: Field = path("in_profile", false, "显式 xprofile.json");
const PROFILE_MODE: Field = enumeration(
    "profile_mode",
    "\"auto\"",
    &["auto", "file", "builtin", "media"],
    &["file", "builtin", "media"],
    "profile 来源模式",
);
const PROJECT_MODE: Field = enumeration(
    "mode",
    "\"auto\"",
    &["auto", "project", "discover"],
    &["project", "discover"],
    "项目或发现模式",
);
const TARGET: Field = strings("target", "包名、实例 ID 或解析目标，可重复");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandKind {
    Build,
    Pack,
    Index,
    Resolve,
    Bundle,
    Contract,
    Plan,
    Apply,
    Stage,
    Strategy,
    Deploy,
    Verify,
    Check,
    Install,
    Create,
    Bump,
    Graph,
    Unbundle,
    Unpack,
    Remove,
    Undo,
    Show,
    List,
    HistoryList,
    HistoryShow,
    HistoryDiff,
}

impl CommandKind {
    pub fn is_history(self) -> bool {
        matches!(
            self,
            CommandKind::HistoryList | CommandKind::HistoryShow | CommandKind::HistoryDiff
        )
    }
}

pub struct CommandSpec {
    pub name: &'static str,
    pub kind: CommandKind,
    pub about: &'static str,
    pub required_usage: &'static str,
    pub constraints_help: &'static str,
    pub fields: &'static [Field],
}

const BUILD_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    paths("in_project", "已冻结的项目目录，可重复"),
    integer("jobs", "并行任务数，缺省 min(cpu, 8)"),
    PROJECT_MODE,
    OUTPUT,
    path("workdir", false, "构建工作区"),
];
const PACK_FIELDS: &[Field] = &[
    EFFECTIVE,
    enumeration(
        "arch",
        "\"host\"",
        &["host", "amd64", "arm64", "all"],
        &["amd64", "arm64", "all"],
        "目标架构",
    ),
    INPUT,
    path("in_build_pointer", false, "build 成功指针"),
    paths("in_project", "已冻结的项目目录，可重复"),
    path("in_stage", false, "外部完整 payload 根"),
    PROJECT_MODE,
    OUTPUT,
    enumeration(
        "stage_source",
        "\"auto\"",
        &["auto", "build_pointer", "external_stage"],
        &["build_pointer", "external_stage"],
        "stage 来源",
    ),
];
const INDEX_FIELDS: &[Field] = &[
    EFFECTIVE,
    boolean("allow_external_deps", "允许单仓库保留外部 package 依赖"),
    INPUT,
    path("in_env_dir", false, "xpn/4 环境定义目录"),
    paths("in_pack_pointer", "pack 成功指针，可重复"),
    paths("in_repo", "已索引仓库，可重复"),
    enumeration(
        "mode",
        "\"auto\"",
        &["auto", "create", "merge"],
        &["create", "merge"],
        "创建或合并模式",
    ),
    boolean("no_release", "生成无完整 release 宣称的部分介质"),
    OUTPUT,
    string("release_codename", "null", false, "发布代号"),
    string("release_name", "null", false, "发布名"),
    string("release_version", "null", false, "发布版本"),
    string("source_id", "null", false, "单仓库来源 ID"),
];
const RESOLVE_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    path("in_index_pointer", false, "index 成功指针"),
    OUTPUT,
    TARGET,
];
const BUNDLE_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    IN_PROFILE,
    path("in_resolve_pointer", false, "resolve 成功指针"),
    OUTPUT,
    PROFILE_MODE,
];
const CONTRACT_FIELDS: &[Field] = &[
    EFFECTIVE,
    string(
        "deployment_id",
        "null",
        true,
        "跨版本稳定的部署标识（PD-005/AD-036 必填）",
    ),
    string(
        "created_at",
        "null",
        false,
        "契约创建时间（UTC ISO8601，可显式外部时间输入；缺省使用当前 UTC）",
    ),
    INPUT,
    IN_PROFILE,
    OUTPUT,
    PROFILE_MODE,
];
const PLAN_FIELDS: &[Field] = &[
    EFFECTIVE,
    enumeration(
        "plan_command",
        "\"install\"",
        &["install", "remove", "undo"],
        &["install", "remove", "undo"],
        "计划命令",
    ),
    INPUT,
    INSTALL_ROOT,
    OUTPUT,
    strings("strategy_for", "实例策略 <instance=tar|deb>，可重复"),
    string("target", "null", false, "remove 计划的实例目标"),
    boolean("allow_breaking_deps", "remove 计划允许破坏仍存在的反向依赖"),
    boolean("purge_conffiles", "remove 计划同时删除保留的 conffiles"),
];
const APPLY_FIELDS: &[Field] = &[
    EFFECTIVE,
    boolean("allow_breaking_deps", "remove 计划允许破坏仍存在的反向依赖"),
    INPUT,
    path("media", false, "介质目录或 .xpse（install 计划必填）"),
];
const VERIFY_FIELDS: &[Field] = &[EFFECTIVE, INPUT, path("trust", false, "trust.json")];
const DEPLOY_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    path("in_bundle_pointer", false, "bundle 成功指针"),
    IN_PROFILE,
    INSTALL_ROOT,
    PROFILE_MODE,
    enumeration(
        "strategy",
        "null",
        &["tar", "deb"],
        &["tar", "deb"],
        "默认安装策略",
    ),
    strings("strategy_for", "实例策略 <instance=tar|deb>，可重复"),
];
const STAGE_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    path("media", true, "用于复验的 .xpse 介质"),
    OUTPUT,
];
const STRATEGY_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    OUTPUT,
    enumeration(
        "strategy",
        "\"tar\"",
        &["tar", "deb"],
        &["tar", "deb"],
        "artifact 策略",
    ),
];
const INSTALL_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    path("media", true, "用于 TrustGate 复验的 .xpse 或 media 目录"),
    string("target", "null", true, "plan 中唯一要安装的实例 ID"),
];
const CHECK_FIELDS: &[Field] = &[
    EFFECTIVE,
    boolean("installed", "只读检查本机已安装状态，不读取介质"),
    INPUT,
    IN_PROFILE,
    INSTALL_ROOT,
    PROFILE_MODE,
    enumeration(
        "strategy",
        "null",
        &["tar", "deb"],
        &["tar", "deb"],
        "默认安装策略",
    ),
    strings("strategy_for", "实例策略 <instance=tar|deb>，可重复"),
];
const CREATE_FIELDS: &[Field] = &[
    EFFECTIVE,
    string("codename", "\"dev\"", true, "发布代号"),
    string("name", "null", true, "项目及包名"),
    boolean("no_git", "不执行 git init/git add"),
    OUTPUT,
    enumeration(
        "project_type",
        "\"shared_library\"",
        &[
            "shared_library",
            "static_library",
            "executable",
            "ros",
            "resource",
            "meta",
        ],
        &[
            "shared_library",
            "static_library",
            "executable",
            "ros",
            "resource",
            "meta",
        ],
        "项目类型",
    ),
];
const BUMP_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    enumeration(
        "part",
        "null",
        &["patch", "minor", "major"],
        &["patch", "minor", "major"],
        "递增级别",
    ),
    string("set", "null", false, "直接设置版本"),
];
const GRAPH_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    boolean("installed", "读取已安装依赖图"),
    path("out_dot", false, "Graphviz DOT 输出"),
    path("out_png", false, "PNG 输出"),
    INSTALL_ROOT,
];
const EXTRACT_FIELDS: &[Field] = &[
    EFFECTIVE,
    INPUT,
    OUTPUT,
    enumeration(
        "layout",
        "\"media\"",
        &["media", "payload"],
        &["media", "payload"],
        "输出布局",
    ),
    strings("select", "只解匹配成员(glob)"),
    strings("exclude", "排除匹配成员(glob)"),
    enumeration(
        "on_missing",
        "\"error\"",
        &["error", "skip"],
        &["error", "skip"],
        "选择模式无匹配时",
    ),
    enumeration(
        "on_extra",
        "\"warn\"",
        &["ignore", "warn", "error"],
        &["ignore", "warn", "error"],
        "未选中成员时",
    ),
    enumeration(
        "dirs",
        "\"create\"",
        &["create", "skip"],
        &["create", "skip"],
        "目录条目",
    ),
    enumeration(
        "empty_dirs",
        "\"keep\"",
        &["keep", "drop"],
        &["keep", "drop"],
        "空目录",
    ),
    strings("strip_prefix", "去掉路径前缀"),
    strings("map", "路径映射 from:to"),
    enumeration(
        "mode_source",
        "\"archive\"",
        &["archive", "fixed"],
        &["archive", "fixed"],
        "mode 来源",
    ),
    path("from_profile", false, "按 profile rootdir 布局"),
    path("from_plan", false, "只解计划引用的成员"),
    boolean("substitute", "按计划实例替换占位符(需 from_plan)"),
    boolean("apply_owner", "按计划 uid/gid 设置 owner(需 from_plan)"),
    boolean("overwrite", "允许原子替换输出"),
];
const UNDO_FIELDS: &[Field] = &[
    EFFECTIVE,
    boolean("dry_run", "只输出撤销计划"),
    boolean("allow_breaking_deps", "允许破坏仍存在的反向依赖"),
    INSTALL_ROOT,
];
const REMOVE_FIELDS: &[Field] = &[
    EFFECTIVE,
    boolean("allow_breaking_deps", "允许破坏仍存在的反向依赖"),
    boolean("dry_run", "只输出卸载计划"),
    INSTALL_ROOT,
    boolean("purge_conffiles", "同时删除保留的 conffiles"),
    string("target", "null", true, "包名或完整实例 ID"),
];
const SHOW_FIELDS: &[Field] = &[
    EFFECTIVE,
    INSTALL_ROOT,
    string("target", "null", true, "包名或完整实例 ID"),
];
const ROOT_ONLY_FIELDS: &[Field] = &[EFFECTIVE, INSTALL_ROOT];
const HISTORY_ID_FIELDS: &[Field] = &[
    EFFECTIVE,
    string("operate_id", "null", true, "操作 ID"),
    INSTALL_ROOT,
];

pub const COMMANDS: &[CommandSpec] = &[
    CommandSpec {
        name: "build",
        kind: CommandKind::Build,
        about: "编译项目到 stage 树",
        required_usage: "--in <VALUE> --out <VALUE> --workdir <VALUE>",
        constraints_help: "互斥: mode=project 不允许 in_project；mode=discover 需要非空 in_project；--load 与业务参数及 print 标志互斥",
        fields: BUILD_FIELDS,
    },
    CommandSpec {
        name: "pack",
        kind: CommandKind::Pack,
        about: "打包 .zxp",
        required_usage: "--in <VALUE> --out <VALUE>",
        constraints_help: "约束: mode=project 不允许 in_project；mode=discover 需要非空 in_project 且不允许 external_stage；stage_source=external_stage 需要 in_stage 且不允许 in_build_pointer",
        fields: PACK_FIELDS,
    },
    CommandSpec {
        name: "index",
        kind: CommandKind::Index,
        about: "生成或合并 xp_index.json",
        required_usage: "(--in <VALUE> | --in_repo <VALUE>...) --out <VALUE>",
        constraints_help: "约束: merge 模式需要 in_repo 且不允许 in/allow_external_deps；create 模式需要 in 且 in_repo 为空；release_name/release_version/release_codename 必须同时提供且与 no_release 互斥",
        fields: INDEX_FIELDS,
    },
    CommandSpec {
        name: "resolve",
        kind: CommandKind::Resolve,
        about: "解析生成 xp_lock.json",
        required_usage: "--in <VALUE>",
        constraints_help: "约束: --load 与业务参数、--print_default_json、--print_effective_json 互斥；--print_default_json 与 --print_effective_json 互斥",
        fields: RESOLVE_FIELDS,
    },
    CommandSpec {
        name: "bundle",
        kind: CommandKind::Bundle,
        about: "生成自包含 .xpse",
        required_usage: "--in <VALUE>",
        constraints_help: "约束: profile_mode=file 需要 in_profile；profile_mode=builtin 不允许 in_profile；bundle 不允许 profile_mode=media",
        fields: BUNDLE_FIELDS,
    },
    CommandSpec {
        name: "contract",
        kind: CommandKind::Contract,
        about: "生成目标无关的部署契约",
        required_usage: "--in <VALUE>",
        constraints_help: "约束: profile_mode=file 需要 in_profile；profile_mode=builtin 不允许 in_profile；bundle 不允许 profile_mode=media",
        fields: CONTRACT_FIELDS,
    },
    CommandSpec {
        name: "plan",
        kind: CommandKind::Plan,
        about: "生成部署计划",
        required_usage: "(--in <VALUE> | --install_root <VALUE>)",
        constraints_help: "约束: plan_command=install 需要 in 与 install_root；plan_command=remove/undo 需要 install_root；strategy_for 必须为 instance=tar|deb",
        fields: PLAN_FIELDS,
    },
    CommandSpec {
        name: "apply",
        kind: CommandKind::Apply,
        about: "执行已生成的部署计划",
        required_usage: "--in <VALUE>",
        constraints_help: "约束: install/remove 计划需要 media（目录或 .xpse）；remove 授权见 --allow_breaking_deps",
        fields: APPLY_FIELDS,
    },
    CommandSpec {
        name: "stage",
        kind: CommandKind::Stage,
        about: "按计划/介质物化 stage 树与 stage-manifest（不写目标状态）",
        required_usage: "--in <VALUE> --media <VALUE> --out <VALUE>",
        constraints_help: "约束: --load 与业务参数、--print_default_json、--print_effective_json 互斥；--print_default_json 与 --print_effective_json 互斥",
        fields: STAGE_FIELDS,
    },
    CommandSpec {
        name: "strategy",
        kind: CommandKind::Strategy,
        about: "从 stage 生成 tar/deb artifacts 与 artifact-manifest",
        required_usage: "--in <VALUE> --out <VALUE>",
        constraints_help: "约束: --load 与业务参数、--print_default_json、--print_effective_json 互斥；--print_default_json 与 --print_effective_json 互斥",
        fields: STRATEGY_FIELDS,
    },
    CommandSpec {
        name: "deploy",
        kind: CommandKind::Deploy,
        about: "从 .xpse 一键部署（verify → plan → apply）",
        required_usage: "--in <VALUE>",
        constraints_help: "约束: 输入必须是 .xpse 文件（media 目录先执行 bundle）；profile_mode 规则同 contract",
        fields: DEPLOY_FIELDS,
    },
    CommandSpec {
        name: "verify",
        kind: CommandKind::Verify,
        about: "校验介质签名与信任策略",
        required_usage: "--in <VALUE>",
        constraints_help: "约束: --in 可为 .xpse、介质目录或计划 JSON；计划签名由 --trust 策略约束",
        fields: VERIFY_FIELDS,
    },
    CommandSpec {
        name: "check",
        kind: CommandKind::Check,
        about: "生成并检查只读安装计划",
        required_usage: "(--in <VALUE> | --install_root <VALUE>)",
        constraints_help: "约束: --installed 与 in 互斥且需要 install_root；非 --installed 需要 in 或 --installed；strategy_for 必须为 instance=tar|deb；profile_mode=file 需要 in_profile",
        fields: CHECK_FIELDS,
    },
    CommandSpec {
        name: "install",
        kind: CommandKind::Install,
        about: "按计划安装介质",
        required_usage: "--in <VALUE> --media <VALUE> --target <VALUE>...",
        constraints_help: "约束: install_root 只能来自 plan，不接受 CLI 覆盖",
        fields: INSTALL_FIELDS,
    },
    CommandSpec {
        name: "create",
        kind: CommandKind::Create,
        about: "创建项目骨架",
        required_usage: "--name <VALUE> --out <VALUE>",
        constraints_help: "约束: name 决定默认输出目录名；codename/project_type 有默认值；--no_git 跳过 git 初始化",
        fields: CREATE_FIELDS,
    },
    CommandSpec {
        name: "bump",
        kind: CommandKind::Bump,
        about: "更新项目版本",
        required_usage: "--in <VALUE> (--part <VALUE> | --set <VALUE>)",
        constraints_help: "约束: --part 与 --set 互斥；两者均缺省时 part=patch",
        fields: BUMP_FIELDS,
    },
    CommandSpec {
        name: "graph",
        kind: CommandKind::Graph,
        about: "显示或导出依赖 DAG",
        required_usage: "",
        constraints_help: "约束: --installed 与 --in 互斥",
        fields: GRAPH_FIELDS,
    },
    CommandSpec {
        name: "unbundle",
        kind: CommandKind::Unbundle,
        about: "解包 .xpse",
        required_usage: "--in <VALUE> --out <VALUE>",
        constraints_help: "约束: --substitute 需要 --from_plan；--apply_owner 需要 --from_plan",
        fields: EXTRACT_FIELDS,
    },
    CommandSpec {
        name: "unpack",
        kind: CommandKind::Unpack,
        about: "解包 .zxp",
        required_usage: "--in <VALUE> --out <VALUE>",
        constraints_help: "约束: --substitute 需要 --from_plan；--apply_owner 需要 --from_plan",
        fields: EXTRACT_FIELDS,
    },
    CommandSpec {
        name: "remove",
        kind: CommandKind::Remove,
        about: "卸载实例及其独占私有闭包",
        required_usage: "--install_root <VALUE> --target <VALUE>",
        constraints_help: "约束: 破坏仍存在的反向依赖需要 --allow_breaking_deps；--dry_run 只输出计划",
        fields: REMOVE_FIELDS,
    },
    CommandSpec {
        name: "undo",
        kind: CommandKind::Undo,
        about: "撤销最近一次实际修改",
        required_usage: "--install_root <VALUE>",
        constraints_help: "约束: 破坏仍存在的反向依赖需要 --allow_breaking_deps；--dry_run 只输出计划",
        fields: UNDO_FIELDS,
    },
    CommandSpec {
        name: "show",
        kind: CommandKind::Show,
        about: "显示实例详情",
        required_usage: "--install_root <VALUE> --target <VALUE>",
        constraints_help: "约束: --load 与业务参数、--print_default_json、--print_effective_json 互斥；--print_default_json 与 --print_effective_json 互斥",
        fields: SHOW_FIELDS,
    },
    CommandSpec {
        name: "list",
        kind: CommandKind::List,
        about: "列出安装状态",
        required_usage: "--install_root <VALUE>",
        constraints_help: "约束: --load 与业务参数、--print_default_json、--print_effective_json 互斥；--print_default_json 与 --print_effective_json 互斥",
        fields: ROOT_ONLY_FIELDS,
    },
    CommandSpec {
        name: "history list",
        kind: CommandKind::HistoryList,
        about: "列出操作历史",
        required_usage: "--install_root <VALUE>",
        constraints_help: "约束: --load 与业务参数、--print_default_json、--print_effective_json 互斥；--print_default_json 与 --print_effective_json 互斥",
        fields: ROOT_ONLY_FIELDS,
    },
    CommandSpec {
        name: "history show",
        kind: CommandKind::HistoryShow,
        about: "显示操作档案",
        required_usage: "--install_root <VALUE> --operate_id <VALUE>",
        constraints_help: "约束: operate_id 必须为已存在操作 ID；install_root 可在外层或子命令提供",
        fields: HISTORY_ID_FIELDS,
    },
    CommandSpec {
        name: "history diff",
        kind: CommandKind::HistoryDiff,
        about: "显示操作实例差异",
        required_usage: "--install_root <VALUE> --operate_id <VALUE>",
        constraints_help: "约束: operate_id 必须为已存在操作 ID；install_root 可在外层或子命令提供",
        fields: HISTORY_ID_FIELDS,
    },
];

pub fn spec(name: &str) -> Result<&'static CommandSpec> {
    COMMANDS
        .iter()
        .find(|spec| spec.name == name)
        .ok_or_else(|| CommandError::usage(format!("未知命令: {}", name)))
}

fn default(field: &Field) -> Value {
    serde_json::from_str(field.default).unwrap()
}

fn meta_arg(name: &'static str, action: ArgAction, help: &'static str) -> Arg {
    Arg::new(name).long(name).action(action).help(help)
}

fn help_default_text(default: &str) -> Option<String> {
    if default == "null" {
        return None;
    }
    if default.starts_with('"') && default.ends_with('"') && default.len() >= 2 {
        return Some(default[1..default.len() - 1].to_string());
    }
    Some(default.to_string())
}

fn command_cli(spec: &CommandSpec) -> ClapCommand {
    let leaf = spec.name.split_whitespace().last().unwrap();
    let mut command = ClapCommand::new(leaf).about(spec.about);
    let required_usage = spec.required_usage;
    let usage = if required_usage.is_empty() {
        format!("xpn {} [OPTIONS]", spec.name)
    } else {
        format!(
            "xpn {} {} [OPTIONS]\n\n可选参数:\n  --load <FILE>  从 Command JSON 加载完整业务参数\n  --print_default_json / --print_effective_json  输出 Raw/Effective Command JSON\n\n{}",
            spec.name, required_usage, spec.constraints_help
        )
    };
    command = command.override_usage(usage).after_help(format!(
        "约束与默认值:\n- {}\n- 必填参数: {}\n- 可选参数默认值见各 --参数说明中的 [默认: ...]；枚举允许值见 [possible values: ...]",
        spec.constraints_help,
        if required_usage.is_empty() { "无（见各参数说明）" } else { required_usage }
    ));
    let business: Vec<&str> = spec.fields.iter().map(|field| field.name).collect();
    for field in spec.fields {
        if spec.kind.is_history() && field.name == "install_root" {
            continue;
        }
        let mut help = field.help.to_string();
        if field.required && field.default == "null" {
            help.push_str(" [必填]");
        }
        if let Some(default_text) = help_default_text(field.default) {
            if !matches!(field.kind, Kind::Bool) || field.default == "true" {
                help.push_str(&format!(" [默认: {}]", default_text));
            }
        }
        let mut arg = Arg::new(field.name)
            .long(field.name)
            .help(help)
            .value_name(if field.list { "VALUE..." } else { "VALUE" });
        arg = match field.kind {
            Kind::Bool => arg.action(ArgAction::SetTrue),
            _ if field.list => arg.action(ArgAction::Append),
            _ => arg.action(ArgAction::Set),
        };
        if matches!(field.kind, Kind::Enum(_, _)) {
            let Kind::Enum(raw, _) = field.kind else {
                unreachable!()
            };
            arg = arg.value_parser(clap::builder::PossibleValuesParser::new(raw));
        }
        if field.name == "jobs" {
            arg = arg.short('j');
        }
        if field.name == "created_at" {
            arg = arg.alias("created-at");
        }
        command = command.arg(arg);
    }
    command = command.arg(
        meta_arg("load", ArgAction::Set, "从 Command JSON 加载全部业务参数")
            .value_name("FILE")
            .conflicts_with_all(business.clone())
            .conflicts_with("print_default_json")
            .conflicts_with("print_effective_json"),
    );
    command = command.arg(
        meta_arg(
            "print_default_json",
            ArgAction::SetTrue,
            "输出 Raw 默认 Command JSON",
        )
        .conflicts_with_all(business)
        .conflicts_with("load")
        .conflicts_with("print_effective_json"),
    );
    command = command.arg(
        meta_arg(
            "print_effective_json",
            ArgAction::SetTrue,
            "输出冻结的 Effective Command JSON",
        )
        .conflicts_with("load")
        .conflicts_with("print_default_json"),
    );
    command
}

pub fn cli() -> ClapCommand {
    let mut root = ClapCommand::new("xpn")
        .version(env!("CARGO_PKG_VERSION"))
        .about("离线 C++/ROS 包管理器")
        .subcommand_required(true)
        .arg(
            Arg::new("json")
                .long("json")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("stdout 输出一个完整 JSON，日志写 stderr"),
        )
        .arg(
            Arg::new("verbose")
                .long("verbose")
                .short('v')
                .global(true)
                .action(ArgAction::SetTrue)
                .help("详细输出"),
        )
        .arg(
            Arg::new("debug")
                .long("debug")
                .global(true)
                .action(ArgAction::SetTrue)
                .help("调试输出"),
        );
    let mut history = ClapCommand::new("history")
        .about("操作历史")
        .subcommand_required(true)
        .arg(
            Arg::new("install_root")
                .long("install_root")
                .global(true)
                .value_name("DIR")
                .help("目标安装根（history 外层与内层等价）"),
        );
    for spec in COMMANDS {
        if spec.kind.is_history() {
            history = history.subcommand(command_cli(spec));
        } else {
            root = root.subcommand(command_cli(spec));
        }
    }
    root.subcommand(history)
}

pub struct Invocation {
    pub name: String,
    pub matches: ArgMatches,
    pub json: bool,
    pub verbose: bool,
    pub debug: bool,
}

pub fn invocation(matches: &ArgMatches) -> Result<Invocation> {
    let (parent, matches) = matches
        .subcommand()
        .ok_or_else(|| CommandError::usage("缺少子命令"))?;
    let (name, leaf) = if parent == "history" {
        let (child, matches) = matches
            .subcommand()
            .ok_or_else(|| CommandError::usage("history 需要 list/show/diff"))?;
        (format!("history {}", child), matches.clone())
    } else {
        (parent.to_string(), matches.clone())
    };
    spec(&name)?;
    Ok(Invocation {
        name,
        matches: leaf,
        json: matches.get_flag("json"),
        verbose: matches.get_flag("verbose"),
        debug: matches.get_flag("debug"),
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct EffectiveCommand {
    pub name: String,
    fields: BTreeMap<String, Value>,
}

impl EffectiveCommand {
    pub fn to_value(&self) -> Value {
        let mut object = Map::new();
        object.insert("spec".into(), json!(crate::xpkg::SPEC_VERSION));
        object.insert("type".into(), json!("command"));
        object.insert("command".into(), json!(self.name));
        for (name, value) in &self.fields {
            object.insert(name.clone(), value.clone());
        }
        Value::Object(object)
    }

    pub fn canonical_json(&self) -> String {
        format!(
            "{}\n",
            serde_json::to_string_pretty(&self.to_value()).unwrap()
        )
    }

    pub fn canonical_argv(&self) -> Vec<String> {
        let mut argv = vec!["xpn".to_string()];
        argv.extend(self.name.split_whitespace().map(str::to_string));
        for (name, value) in &self.fields {
            let flag = format!("--{}", name);
            match value {
                Value::Null | Value::Bool(false) => {}
                Value::Bool(true) => argv.push(flag),
                Value::Array(items) => {
                    for item in items {
                        argv.push(flag.clone());
                        argv.push(scalar_text(item));
                    }
                }
                _ => {
                    argv.push(flag);
                    argv.push(scalar_text(value));
                }
            }
        }
        argv
    }

    pub fn canonical_cli(&self) -> String {
        self.canonical_argv()
            .iter()
            .map(|part| crate::xpkg::shell_quote_if_safe(part))
            .collect::<Vec<_>>()
            .join(" ")
    }

    pub fn text(&self, name: &str) -> Option<String> {
        self.fields.get(name)?.as_str().map(str::to_string)
    }

    pub fn path(&self, name: &str) -> Option<PathBuf> {
        self.text(name).map(PathBuf::from)
    }

    pub fn boolean(&self, name: &str) -> bool {
        self.fields
            .get(name)
            .and_then(Value::as_bool)
            .unwrap_or(false)
    }

    pub fn integer(&self, name: &str) -> Option<usize> {
        self.fields
            .get(name)?
            .as_u64()
            .and_then(|value| usize::try_from(value).ok())
    }

    pub fn strings(&self, name: &str) -> Vec<String> {
        self.fields
            .get(name)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect()
    }

    pub fn paths(&self, name: &str) -> Vec<PathBuf> {
        self.strings(name).into_iter().map(PathBuf::from).collect()
    }

    pub fn sha256(&self) -> String {
        crate::xpkg::sha256_bytes(self.canonical_json().as_bytes())
    }
}

fn scalar_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(value) => value.to_string(),
        _ => unreachable!("canonical CLI only accepts scalar values"),
    }
}

pub(crate) fn read_strict_json(path: &Path) -> Result<Value> {
    crate::json_io::read_strict_json(path).map_err(CommandError::domain)
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut output = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                if !output.pop() && !path.is_absolute() {
                    output.push("..");
                }
            }
            other => output.push(other.as_os_str()),
        }
    }
    output
}

fn absolute(base: &Path, value: &str) -> PathBuf {
    let path = Path::new(value);
    normalize_path(&if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    })
}

fn parse_number(field: &Field, value: &str) -> Result<Value> {
    let number = value.parse::<u64>().map_err(|_| {
        CommandError::usage(format!("{} 必须是正整数", field.name)).field(field.name)
    })?;
    if number == 0 {
        return Err(CommandError::usage(format!("{} 必须大于 0", field.name)).field(field.name));
    }
    Ok(json!(number))
}

fn validate_value(field: &Field, value: &Value, effective: bool) -> Result<()> {
    if value.is_null() {
        if effective
            && field.required
            && (!matches!(field.kind, Kind::Enum(_, _)) || field.default != "null")
        {
            return Err(
                CommandError::usage(format!("冻结命令字段 {} 不得为 null", field.name))
                    .field(field.name),
            );
        }
        return Ok(());
    }
    let validate_scalar = |value: &Value| -> Result<()> {
        match field.kind {
            Kind::String | Kind::Path => {
                if !value.is_string() {
                    return Err(
                        CommandError::usage(format!("{} 必须是字符串或 null", field.name))
                            .field(field.name),
                    );
                }
            }
            Kind::Integer => {
                if value.as_u64().is_none() || value.as_u64() == Some(0) {
                    return Err(
                        CommandError::usage(format!("{} 必须是大于 0 的整数", field.name))
                            .field(field.name),
                    );
                }
            }
            Kind::Bool => {
                if !value.is_boolean() {
                    return Err(CommandError::usage(format!("{} 必须是布尔值", field.name))
                        .field(field.name));
                }
            }
            Kind::Enum(raw, frozen) => {
                let allowed = if effective { frozen } else { raw };
                let text = value.as_str().unwrap_or("");
                if !allowed.contains(&text) {
                    return Err(CommandError::usage(format!(
                        "{} 仅支持 {:?}",
                        field.name, allowed
                    ))
                    .field(field.name));
                }
            }
        }
        Ok(())
    };
    if field.list {
        let items = value.as_array().ok_or_else(|| {
            CommandError::usage(format!("{} 必须是数组", field.name)).field(field.name)
        })?;
        for item in items {
            validate_scalar(item)?;
        }
    } else {
        validate_scalar(value)?;
    }
    Ok(())
}

fn default_value(name: &str) -> Result<Value> {
    let spec = spec(name)?;
    let mut object = Map::new();
    object.insert("spec".into(), json!(crate::xpkg::SPEC_VERSION));
    object.insert("type".into(), json!("command"));
    object.insert("command".into(), json!(name));
    for field in spec.fields {
        object.insert(field.name.into(), default(field));
    }
    Ok(Value::Object(object))
}

pub fn default_json(name: &str) -> Result<String> {
    Ok(format!(
        "{}\n",
        serde_json::to_string_pretty(&default_value(name)?).unwrap()
    ))
}

pub fn print_default(name: &str) -> Result<()> {
    print!("{}", default_json(name)?);
    Ok(())
}

pub fn from_matches(name: &str, matches: &ArgMatches, cwd: &Path) -> Result<EffectiveCommand> {
    let spec = spec(name)?;
    let mut fields = BTreeMap::new();
    for field in spec.fields {
        let value = match field.kind {
            Kind::Bool => json!(matches.get_flag(field.name)),
            _ if field.list => {
                let values = matches
                    .get_many::<String>(field.name)
                    .into_iter()
                    .flatten()
                    .map(|value| json!(value))
                    .collect::<Vec<_>>();
                if values.is_empty() {
                    default(field)
                } else {
                    Value::Array(values)
                }
            }
            _ => match matches.get_one::<String>(field.name) {
                Some(value) if matches!(field.kind, Kind::Integer) => parse_number(field, value)?,
                Some(value) => json!(value),
                None => default(field),
            },
        };
        fields.insert(field.name.to_string(), value);
    }
    finalize(name, fields, cwd, cwd)
}

pub fn load(name: &str, path: &Path, cwd: &Path) -> Result<EffectiveCommand> {
    let supplied = read_strict_json(path)?;
    let object = supplied
        .as_object()
        .ok_or_else(|| CommandError::usage("Command JSON 必须是对象"))?;
    if object.get("spec").is_some_and(|value| {
        value
            .as_str()
            .is_none_or(|text| !crate::xpkg::spec_supported(text))
    }) || object.get("type").is_some_and(|value| value != "command")
        || object.get("command").is_some_and(|value| value != name)
    {
        return Err(CommandError::usage(format!(
            "Command JSON 的 spec/type/command 与 {} 不符",
            name
        )));
    }
    let spec = spec(name)?;
    for key in object.keys() {
        if !["spec", "type", "command"].contains(&key.as_str())
            && !spec.fields.iter().any(|field| field.name == key)
        {
            return Err(
                CommandError::usage(format!("Command JSON 包含未知字段 {}", key)).field(key),
            );
        }
    }
    let frozen = object.get("effective").and_then(Value::as_bool) == Some(true);
    let mut fields = BTreeMap::new();
    for field in spec.fields {
        if frozen && !object.contains_key(field.name) {
            return Err(
                CommandError::usage(format!("冻结命令输入缺少字段 {}", field.name))
                    .field(field.name),
            );
        }
        fields.insert(
            field.name.to_string(),
            object
                .get(field.name)
                .cloned()
                .unwrap_or_else(|| default(field)),
        );
    }
    let base = path.parent().unwrap_or(cwd);
    finalize(name, fields, base, cwd)
}

fn set_path(fields: &mut BTreeMap<String, Value>, name: &str, path: PathBuf) -> Result<()> {
    let text = path
        .to_str()
        .ok_or_else(|| CommandError::usage(format!("{} 包含非 UTF-8 路径", name)))?;
    fields.insert(name.to_string(), json!(text));
    Ok(())
}

fn require_effective(fields: &BTreeMap<String, Value>, name: &str) -> Result<()> {
    if fields.get(name).and_then(Value::as_str).is_none() {
        return Err(
            CommandError::usage(format!("参数 {} 必须有明确值", name)).field(name),
        );
    }
    Ok(())
}

fn validate_release(fields: &BTreeMap<String, Value>) -> Result<()> {
    let names = ["release_name", "release_version", "release_codename"];
    let count = names
        .into_iter()
        .filter(|name| !fields[*name].is_null())
        .count();
    if count != 0 && count != 3 {
        return Err(CommandError::usage(
            "release_name/release_version/release_codename 必须同时提供",
        ));
    }
    if count == 3 && fields["no_release"].as_bool() == Some(true) {
        return Err(CommandError::usage("release 三字段与 no_release 互斥"));
    }
    Ok(())
}

fn validate_frozen(spec: &CommandSpec, fields: &BTreeMap<String, Value>) -> Result<()> {
    let name = spec.name;
    let nonnull = |field: &str| fields.get(field).is_some_and(|value| !value.is_null());
    let nonempty_array = |field: &str| {
        fields
            .get(field)
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty())
    };
    match spec.kind {
        CommandKind::Build | CommandKind::Pack => {
            for field in ["in", "out", "mode"] {
                if !nonnull(field) {
                    return Err(
                        CommandError::usage(format!("{} 缺少参数 {}", name, field))
                            .field(field),
                    );
                }
            }
            if spec.kind == CommandKind::Build && !nonnull("workdir") {
                return Err(CommandError::usage("build 缺少参数 workdir").field("workdir"));
            }
            if fields["mode"] == "project" && nonempty_array("in_project") {
                return Err(CommandError::usage("mode=project 不允许 in_project"));
            }
            if fields["mode"] == "discover" && !nonempty_array("in_project") {
                return Err(CommandError::usage("mode=discover 的冻结项目集合为空"));
            }
            if spec.kind == CommandKind::Pack {
                let external = fields["stage_source"] == "external_stage";
                if external != nonnull("in_stage") {
                    return Err(CommandError::usage("stage_source 与 in_stage 不一致"));
                }
                if external && nonnull("in_build_pointer") {
                    return Err(CommandError::usage(
                        "external_stage 不允许 in_build_pointer",
                    ));
                }
                if fields["mode"] == "discover" && external {
                    return Err(CommandError::usage("发现模式不允许 external_stage"));
                }
            }
        }
        CommandKind::Index => {
            validate_release(fields)?;
            if fields["mode"] == "merge" {
                if nonnull("in") || !nonempty_array("in_repo") || !nonnull("out") {
                    return Err(CommandError::usage(
                        "index merge 要求 in=null、非空 in_repo 和显式 out",
                    ));
                }
            } else if !nonnull("in") || !nonnull("out") || nonempty_array("in_repo") {
                return Err(CommandError::usage(
                    "index create 要求 in/out 且 in_repo 为空",
                ));
            }
        }
        CommandKind::Resolve | CommandKind::Bundle | CommandKind::Contract => {
            for field in ["in", "out"] {
                if !nonnull(field) {
                    return Err(
                        CommandError::usage(format!("{} 缺少参数 {}", name, field))
                            .field(field),
                    );
                }
            }
        }
        CommandKind::Apply if !nonnull("in") => {
            return Err(CommandError::usage("apply 需要 in(计划)"));
        }
        CommandKind::Stage if !nonnull("in") || !nonnull("media") || !nonnull("out") => {
            return Err(CommandError::usage("stage 需要 in(计划)、media 与 out"));
        }
        CommandKind::Strategy if !nonnull("in") || !nonnull("out") => {
            return Err(CommandError::usage(
                "strategy 需要 in(stage-manifest) 与 out",
            ));
        }
        CommandKind::Verify if !nonnull("in") => {
            return Err(CommandError::usage("verify 需要 in"));
        }
        CommandKind::Check if fields["installed"].as_bool() == Some(true) && !nonnull("install_root") => {
            return Err(CommandError::usage("check --installed 需要 install_root"));
        }
        CommandKind::Check if fields["installed"].as_bool() == Some(true) && nonnull("in") => {
            return Err(CommandError::usage(
                "check --installed 与 --in 互斥；本机检查不读取介质",
            ));
        }
        CommandKind::Check if fields["installed"].as_bool() != Some(true) && !nonnull("in") => {
            return Err(CommandError::usage("check 需要 in 或 --installed"));
        }
        CommandKind::Install if !nonnull("in") || !nonnull("target") || !nonnull("media") => {
            return Err(CommandError::usage(
                "install 需要 in(plan)、target 与 media",
            ));
        }
        CommandKind::Install if nonnull("install_root") => {
            return Err(CommandError::usage(
                "install 的 install_root 只能来自 plan，不接受 CLI 覆盖",
            ));
        }
        CommandKind::Plan if fields["plan_command"] == "remove" && !nonnull("install_root") => {
            return Err(CommandError::usage("plan remove 需要 install_root"));
        }
        CommandKind::Plan
            if fields["plan_command"] == "install"
                && (!nonnull("in") || !nonnull("install_root")) =>
        {
            return Err(CommandError::usage(
                "plan install 需要确定的 in 和 install_root",
            ));
        }
        CommandKind::Plan if fields["plan_command"] == "undo" && !nonnull("install_root") => {
            return Err(CommandError::usage("plan undo 需要 install_root"));
        }
        CommandKind::Create | CommandKind::Unbundle | CommandKind::Unpack
            if (!nonnull("in") && spec.kind != CommandKind::Create) || !nonnull("out") =>
        {
            return Err(CommandError::usage("输入和输出路径必须明确"));
        }
        CommandKind::Unbundle | CommandKind::Unpack
            if fields["substitute"].as_bool() == Some(true) && !nonnull("from_plan") =>
        {
            return Err(CommandError::usage("--substitute 需要 --from_plan").field("from_plan"));
        }
        CommandKind::Unbundle | CommandKind::Unpack
            if fields["apply_owner"].as_bool() == Some(true) && !nonnull("from_plan") =>
        {
            return Err(CommandError::usage("--apply_owner 需要 --from_plan").field("from_plan"));
        }
        CommandKind::Bump if !nonnull("in") || !nonnull("part") && !nonnull("set") => {
            return Err(CommandError::usage("bump.in 必填，part 与 set 互斥"));
        }
        CommandKind::Graph if fields["installed"].as_bool() == Some(true) && nonnull("in") => {
            return Err(CommandError::usage("installed 与 in 互斥"));
        }
        _ => {}
    }
    if matches!(
        spec.kind,
        CommandKind::Bundle | CommandKind::Contract | CommandKind::Check
    ) {
        match fields["profile_mode"].as_str().unwrap_or("") {
            "file" if !nonnull("in_profile") => {
                return Err(CommandError::usage("profile_mode=file 需要 in_profile"));
            }
            "builtin" | "media" if nonnull("in_profile") => {
                return Err(CommandError::usage(
                    "builtin/media profile 不允许 in_profile",
                ));
            }
            "media" if spec.kind == CommandKind::Bundle => {
                return Err(CommandError::usage("bundle 不允许 profile_mode=media"));
            }
            _ => {}
        }
    }
    if matches!(spec.kind, CommandKind::Check | CommandKind::Plan) {
        let mut instances = std::collections::BTreeSet::new();
        for item in fields["strategy_for"].as_array().into_iter().flatten() {
            let item = item.as_str().unwrap_or_default();
            let (instance, strategy) = item
                .split_once('=')
                .ok_or_else(|| CommandError::usage("strategy_for 需要 instance=tar|deb"))?;
            if !["tar", "deb"].contains(&strategy) {
                return Err(CommandError::usage("strategy_for 策略仅支持 tar/deb"));
            }
            if instance.contains(':') {
                crate::identity::InstanceId::parse(instance)?;
            } else if instance.is_empty()
                || !instance.chars().all(|character| {
                    character.is_ascii_lowercase()
                        || character.is_ascii_digit()
                        || "._-".contains(character)
                })
            {
                return Err(CommandError::usage(format!("非法实例选择器: {}", instance)));
            }
            if !instances.insert(instance) {
                return Err(CommandError::usage(format!("实例策略重复: {}", instance)));
            }
        }
    }
    for target in fields
        .get("target")
        .into_iter()
        .filter_map(Value::as_array)
        .flatten()
    {
        if let Some(target) = target.as_str().filter(|target| target.contains(':')) {
            crate::identity::InstanceId::parse(target)?;
        }
    }
    Ok(())
}

fn finalize(
    name: &str,
    mut fields: BTreeMap<String, Value>,
    base: &Path,
    discovery_base: &Path,
) -> Result<EffectiveCommand> {
    let spec = spec(name)?;
    let kind = spec.kind;
    let effective = fields["effective"].as_bool() == Some(true);
    for field in spec.fields {
        let value = fields
            .get(field.name)
            .cloned()
            .unwrap_or_else(|| default(field));
        validate_value(field, &value, effective)?;
        fields.insert(field.name.to_string(), value);
    }
    if !effective {
        for field in spec.fields {
            if !matches!(field.kind, Kind::Path) {
                continue;
            }
            if field.list {
                let paths = fields[field.name]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|value| {
                        let path = absolute(base, value.as_str().unwrap());
                        let text = path.to_str().ok_or_else(|| {
                            CommandError::usage(format!("{} 包含非 UTF-8 路径", field.name))
                        })?;
                        Ok(json!(text))
                    })
                    .collect::<Result<Vec<_>>>()?;
                fields.insert(field.name.to_string(), Value::Array(paths));
            } else if let Some(value) = fields[field.name].as_str().map(str::to_string) {
                set_path(&mut fields, field.name, absolute(base, &value))?;
            }
        }
    }
    if effective {
        for field in spec.fields {
            if matches!(field.kind, Kind::Path) {
                for value in if field.list {
                    fields[field.name].as_array().cloned().unwrap_or_default()
                } else {
                    vec![fields[field.name].clone()]
                } {
                    if let Some(path) = value.as_str() {
                        if !Path::new(path).is_absolute() {
                            return Err(CommandError::usage(format!(
                                "参数 {} 必须是绝对路径",
                                field.name
                            ))
                            .field(field.name));
                        }
                    }
                }
            }
        }
        validate_frozen(spec, &fields)?;
        return Ok(EffectiveCommand {
            name: name.to_string(),
            fields,
        });
    }

    match kind {
        CommandKind::Build | CommandKind::Pack => {
            let mode = fields["mode"].as_str().unwrap().to_string();
            if fields["in"].is_null() {
                set_path(&mut fields, "in", discovery_base.to_path_buf())?;
            }
            let input = PathBuf::from(fields["in"].as_str().unwrap());
            let mode = if mode == "auto" {
                if fields["in_project"]
                    .as_array()
                    .is_some_and(|items| !items.is_empty())
                {
                    "discover"
                } else if input.join("xpkg.json").is_file() {
                    let manifest = crate::xpkg::load_xpkg(&input.join("xpkg.json"))?;
                    let nested = crate::pack::discover_projects(&input).len() > 1;
                    if manifest.pkg_type == "meta" && nested {
                        "discover"
                    } else {
                        "project"
                    }
                } else {
                    "discover"
                }
            } else {
                mode.as_str()
            };
            fields.insert("mode".into(), json!(mode));
            if mode == "discover" {
                let projects = if fields["in_project"]
                    .as_array()
                    .is_some_and(|items| !items.is_empty())
                {
                    fields["in_project"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|value| PathBuf::from(value.as_str().unwrap()))
                        .collect::<Vec<_>>()
                } else {
                    crate::pack::discover_projects(&input)
                };
                if projects.is_empty() {
                    return Err(CommandError::domain(format!(
                        "未发现任何 xpn 项目: {}",
                        input.display()
                    )));
                }
                let project_values = projects
                    .iter()
                    .map(|path| {
                        path.to_str()
                            .map(|text| json!(text))
                            .ok_or_else(|| CommandError::usage("in_project 包含非 UTF-8 路径"))
                    })
                    .collect::<Result<Vec<_>>>()?;
                fields.insert("in_project".into(), Value::Array(project_values));
            } else if !fields["in_project"].as_array().unwrap().is_empty() {
                return Err(CommandError::usage("mode=project 不允许 in_project"));
            }
            if kind == CommandKind::Build {
                if fields["workdir"].is_null() {
                    set_path(&mut fields, "workdir", input.clone())?;
                }
                if fields["out"].is_null() {
                    let workdir = PathBuf::from(fields["workdir"].as_str().unwrap());
                    set_path(&mut fields, "out", workdir.join("xpn_out"))?;
                }
                if fields["jobs"].is_null() {
                    let jobs = std::thread::available_parallelism()
                        .map(|value| value.get())
                        .unwrap_or(4)
                        .min(8);
                    fields.insert("jobs".into(), json!(jobs));
                }
            } else {
                if fields["out"].is_null() {
                    set_path(&mut fields, "out", input.join("xpn_out").join("dist"))?;
                }
                if fields["arch"] == "host" {
                    fields.insert("arch".into(), json!(crate::pack::host_arch()));
                }
                let source = if fields["stage_source"] == "auto" {
                    if fields["in_stage"].is_null() {
                        "build_pointer".to_string()
                    } else {
                        "external_stage".to_string()
                    }
                } else {
                    fields["stage_source"].as_str().unwrap().to_string()
                };
                fields.insert("stage_source".into(), json!(source));
                if source == "external_stage" && !fields["in_build_pointer"].is_null() {
                    return Err(CommandError::usage("in_stage 与 in_build_pointer 互斥"));
                }
                if source == "build_pointer" && !fields["in_stage"].is_null() {
                    return Err(CommandError::usage("in_stage 与 in_build_pointer 互斥"));
                }
                if mode == "discover" && source == "external_stage" {
                    return Err(CommandError::usage("in_stage 仅用于单项目模式"));
                }
            }
        }
        CommandKind::Index => {
            let mode = if fields["in_repo"]
                .as_array()
                .is_some_and(|items| !items.is_empty())
            {
                "merge".to_string()
            } else {
                fields["mode"].as_str().unwrap().to_string()
            };
            let mode = if mode == "auto" {
                "create"
            } else {
                mode.as_str()
            };
            fields.insert("mode".into(), json!(mode));
            validate_release(&fields)?;
            if mode == "merge" {
                if fields["out"].is_null() {
                    return Err(CommandError::usage("index mode=merge 必须显式提供 out"));
                }
                if !fields["in"].is_null() {
                    return Err(CommandError::usage(
                        "index mode=merge 不允许 in，请使用 in_repo",
                    ));
                }
                if fields["allow_external_deps"].as_bool() == Some(true) {
                    return Err(CommandError::usage("多仓库合并不允许 allow_external_deps"));
                }
            } else {
                if !fields["in_repo"].as_array().unwrap().is_empty() {
                    return Err(CommandError::usage("index mode=create 不允许 in_repo"));
                }
                if fields["in"].is_null() {
                    let found = find_dist_upwards(discovery_base)
                        .ok_or_else(|| CommandError::domain("index.in 必填且无法自动发现 dist"))?;
                    set_path(&mut fields, "in", found)?;
                }
                if fields["out"].is_null() {
                    let input = PathBuf::from(fields["in"].as_str().unwrap());
                    set_path(
                        &mut fields,
                        "out",
                        input.parent().unwrap_or(&input).join("xp_index.json"),
                    )?;
                }
            }
        }
        CommandKind::Resolve | CommandKind::Bundle | CommandKind::Contract => {
            if fields["in"].is_null() {
                let found = find_media_upwards(discovery_base).ok_or_else(|| {
                    CommandError::domain(format!("{}.in 必填且无法自动发现介质", name))
                })?;
                set_path(&mut fields, "in", found)?;
            }
            let media = PathBuf::from(fields["in"].as_str().unwrap());
            if kind == CommandKind::Resolve && fields["out"].is_null() {
                set_path(&mut fields, "out", media.join("xp_lock.json"))?;
            }
            if kind == CommandKind::Contract {
                resolve_profile(&mut fields, &media, false)?;
                if fields["out"].is_null() {
                    set_path(&mut fields, "out", media.join("contract.json"))?;
                }
            }
            if kind == CommandKind::Bundle {
                resolve_profile(&mut fields, &media, false)?;
                if fields["out"].is_null() {
                    let profile = fields["in_profile"].as_str().map(PathBuf::from);
                    let pointer = fields["in_resolve_pointer"].as_str().map(PathBuf::from);
                    let out = crate::bundle::default_output(
                        &media,
                        profile.as_deref(),
                        pointer.as_deref(),
                        fields["profile_mode"] == "builtin",
                    )?;
                    set_path(&mut fields, "out", out)?;
                }
            }
        }
        CommandKind::Verify => {
            require_effective(&fields, "in")?;
        }
        CommandKind::Apply => {
            require_effective(&fields, "in")?;
        }
        CommandKind::Plan => {
            if fields["plan_command"] == "install" && fields["in"].is_null() {
                let found = find_media_upwards(discovery_base)
                    .ok_or_else(|| CommandError::domain("plan.in 必填且无法自动发现介质"))?;
                set_path(&mut fields, "in", found)?;
            }
            if fields["install_root"].is_null() {
                set_path(&mut fields, "install_root", PathBuf::from("/"))?;
            }
        }
        CommandKind::Install => {
            // install_root 只来自 plan；这里不填默认值，防止调用者隐式指定。
            if let Some(media) = fields["media"].as_str().map(PathBuf::from) {
                if media.is_file()
                    && media
                        .extension()
                        .is_none_or(|extension| extension != "xpse")
                {
                    return Err(CommandError::usage(
                        "散装 zxp 不是安装单位；请先 index/resolve/bundle 生成 .xpse",
                    ));
                }
            }
        }
        CommandKind::Check => {
            if fields["installed"].as_bool() == Some(true) {
                if fields["install_root"].is_null() {
                    return Err(CommandError::usage(
                        "check --installed 需要显式 install_root",
                    ));
                }
            } else {
                if fields["install_root"].is_null() {
                    set_path(&mut fields, "install_root", PathBuf::from("/"))?;
                }
                if fields.get("in").is_none_or(Value::is_null)
                    && fields
                        .get("in_bundle_pointer")
                        .is_some_and(|value| !value.is_null())
                {
                    let pointer_path = PathBuf::from(fields["in_bundle_pointer"].as_str().unwrap());
                    let pointer = crate::action::pointer(&pointer_path)?;
                    let xpse = pointer["output"]["xpse"]
                        .as_str()
                        .ok_or_else(|| CommandError::domain("bundle 指针缺少 output.xpse"))?;
                    set_path(&mut fields, "in", absolute(base, xpse))?;
                }
                require_effective(&fields, "in")?;
                let media = PathBuf::from(fields["in"].as_str().unwrap());
                if media.is_dir() {
                    return Err(CommandError::usage(
                        "安装输入必须是 .xpse；media 目录请先执行 bundle",
                    ));
                }
                if media.is_file()
                    && media
                        .extension()
                        .is_none_or(|extension| extension != "xpse")
                {
                    return Err(CommandError::usage(
                        "散装 zxp 不是安装单位；请先 index/resolve/bundle 生成 .xpse",
                    ));
                }
                if media.exists() {
                    resolve_profile(&mut fields, &media, true)?;
                }
            }
        }
        CommandKind::Create => {
            if fields["out"].is_null() {
                let project_name = fields["name"].as_str().unwrap_or("project").to_string();
                set_path(&mut fields, "out", discovery_base.join(&project_name))?;
            }
        }
        CommandKind::Bump => {
            if fields["in"].is_null() {
                set_path(&mut fields, "in", discovery_base.to_path_buf())?;
            }
            if !fields["part"].is_null() && !fields["set"].is_null() {
                return Err(CommandError::usage("part 与 set 互斥"));
            }
            if fields["part"].is_null() && fields["set"].is_null() {
                fields.insert("part".into(), json!("patch"));
            }
        }
        CommandKind::Graph => {
            if fields["installed"].as_bool() == Some(true) && !fields["in"].is_null() {
                return Err(CommandError::usage("installed 与 in 互斥"));
            }
            if fields["install_root"].is_null() {
                set_path(&mut fields, "install_root", PathBuf::from("/"))?;
            }
        }
        CommandKind::Unbundle | CommandKind::Unpack => {
            require_effective(&fields, "in")?;
            if fields["out"].is_null() {
                let input = PathBuf::from(fields["in"].as_str().unwrap());
                let stem = input
                    .file_stem()
                    .ok_or_else(|| CommandError::usage("无法从 in 推导输出目录"))?;
                set_path(&mut fields, "out", discovery_base.join(stem))?;
            }
        }
        CommandKind::Deploy => {
            require_effective(&fields, "in")?;
            if fields["install_root"].is_null() {
                set_path(&mut fields, "install_root", PathBuf::from("/"))?;
            }
            let media = PathBuf::from(fields["in"].as_str().unwrap());
            if media.is_dir() {
                return Err(CommandError::usage(
                    "deploy 输入必须是 .xpse；media 目录请先执行 bundle",
                ));
            }
            if media.is_file()
                && media
                    .extension()
                    .is_none_or(|extension| extension != "xpse")
            {
                return Err(CommandError::usage(
                    "散装 zxp 不是部署单位；请先 index/resolve/bundle 生成 .xpse",
                ));
            }
            if media.exists() {
                resolve_profile(&mut fields, &media, true)?;
            }
        }
        CommandKind::Stage | CommandKind::Strategy => {
            for field in ["in", "out"] {
                require_effective(&fields, field)?;
            }
        }
        CommandKind::Remove
        | CommandKind::Undo
        | CommandKind::Show
        | CommandKind::List
        | CommandKind::HistoryList
        | CommandKind::HistoryShow
        | CommandKind::HistoryDiff => {
            if fields["install_root"].is_null() {
                set_path(&mut fields, "install_root", PathBuf::from("/"))?;
            }
        }
    }
    fields.insert("effective".into(), Value::Bool(true));
    let effective = EffectiveCommand {
        name: name.to_string(),
        fields,
    };
    for field in spec.fields {
        if field.required && !matches!(field.kind, Kind::Enum(_, _)) {
            require_effective(&effective.fields, field.name)?;
        }
    }
    validate_frozen(spec, &effective.fields)?;
    Ok(effective)
}

fn resolve_profile(
    fields: &mut BTreeMap<String, Value>,
    media: &Path,
    require_xpse: bool,
) -> Result<()> {
    let mode = fields["profile_mode"].as_str().unwrap().to_string();
    if mode == "file" && fields["in_profile"].is_null() {
        return Err(CommandError::usage("profile_mode=file 需要 in_profile"));
    }
    if ["builtin", "media"].contains(&mode.as_str()) && !fields["in_profile"].is_null() {
        return Err(CommandError::usage(format!(
            "profile_mode={} 不允许 in_profile",
            mode
        )));
    }
    if mode == "media" && !require_xpse {
        return Err(CommandError::usage("该命令不允许 profile_mode=media"));
    }
    if mode == "media" {
        let valid = media.is_file()
            && media
                .extension()
                .is_some_and(|extension| extension == "xpse")
            && crate::bundle::has_embedded_profile(media)?;
        if !valid {
            return Err(CommandError::usage(
                "profile_mode=media 要求 .xpse 内嵌 xprofile",
            ));
        }
    }
    if mode != "auto" {
        return Ok(());
    }
    if !fields["in_profile"].is_null() {
        fields.insert("profile_mode".into(), json!("file"));
        return Ok(());
    }
    if require_xpse {
        if media.is_file()
            && media
                .extension()
                .is_some_and(|extension| extension == "xpse")
            && crate::bundle::has_embedded_profile(media)?
        {
            fields.insert("profile_mode".into(), json!("media"));
            return Ok(());
        }
        return Err(CommandError::usage(
            "install/check 需要 --in_profile 或 .xpse 内嵌 xprofile，或 --profile_mode builtin",
        ));
    }
    if media.is_dir() && media.join("xprofile.json").is_file() {
        set_path(fields, "in_profile", media.join("xprofile.json"))?;
        fields.insert("profile_mode".into(), json!("file"));
        return Ok(());
    }
    Err(CommandError::usage(
        "bundle 需要 --in_profile 或 media/xprofile.json，或 --profile_mode builtin",
    ))
}

pub fn find_dist_upwards(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start.to_path_buf());
    while let Some(directory) = current {
        let dist = directory.join("xpn_out").join("dist");
        if dist.is_dir()
            && std::fs::read_dir(&dist)
                .map(|mut entries| {
                    entries.any(|entry| {
                        entry
                            .map(|entry| {
                                entry
                                    .path()
                                    .extension()
                                    .is_some_and(|extension| extension == "zxp")
                            })
                            .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        {
            return Some(dist);
        }
        current = directory.parent().map(Path::to_path_buf);
    }
    None
}

pub fn find_media_upwards(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start.to_path_buf());
    while let Some(directory) = current {
        if directory.join("xp_index.json").is_file() {
            return Some(directory);
        }
        let output = directory.join("xpn_out");
        if output.join("xp_index.json").is_file() {
            return Some(output);
        }
        current = directory.parent().map(Path::to_path_buf);
    }
    None
}

#[cfg(test)]
pub fn schema_json() -> Value {
    fn field_schema(field: &Field, frozen: bool) -> Value {
        let mut scalar = match field.kind {
            Kind::String => json!({"type": ["string", "null"]}),
            Kind::Path if frozen => json!({"type": ["string", "null"], "pattern": "^/"}),
            Kind::Path => json!({"type": ["string", "null"]}),
            Kind::Integer => json!({"type": ["integer", "null"], "minimum": 1}),
            Kind::Bool => json!({"type": "boolean"}),
            Kind::Enum(raw, effective) => {
                let allowed = if frozen { effective } else { raw };
                let mut values = allowed.iter().map(|value| json!(value)).collect::<Vec<_>>();
                if field.default == "null" {
                    values.push(Value::Null);
                }
                json!({"type": ["string", "null"], "enum": values})
            }
        };
        if field.list {
            scalar = json!({"type": "array", "items": scalar});
        }
        scalar
    }

    let mut variants = Vec::new();
    for spec in COMMANDS {
        let mut properties = Map::new();
        properties.insert("spec".into(), json!({"const": crate::xpkg::SPEC_VERSION}));
        properties.insert("type".into(), json!({"const": "command"}));
        properties.insert("command".into(), json!({"const": spec.name}));
        for field in spec.fields {
            properties.insert(field.name.into(), field_schema(field, false));
        }
        let mut frozen = Map::new();
        for field in spec.fields {
            if matches!(field.kind, Kind::Path | Kind::Enum(_, _)) {
                frozen.insert(field.name.into(), field_schema(field, true));
            }
        }
        variants.push(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["spec", "type", "command", "effective"],
            "properties": properties,
            "allOf": [{
                "if": {"properties": {"effective": {"const": true}}},
                "then": {
                    "required": spec.fields.iter().map(|field| field.name).collect::<Vec<_>>(),
                    "properties": frozen,
                },
            }],
        }));
    }
    json!({
        "$schema": "http://json-schema.org/draft-07/schema#",
        "$id": "command.v4.schema.json",
        "title": "xpn/4 flat command",
        "oneOf": variants,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_command_has_unique_fields_and_effective_flag() {
        let mut names = std::collections::BTreeSet::new();
        for command in COMMANDS {
            assert!(names.insert(command.name));
            let mut fields = std::collections::BTreeSet::new();
            for field in command.fields {
                assert!(
                    fields.insert(field.name),
                    "{} duplicate {}",
                    command.name,
                    field.name
                );
                serde_json::from_str::<Value>(field.default).unwrap();
            }
            assert!(fields.contains("effective"));
        }
    }

    #[test]
    fn canonical_json_is_stable() {
        let matches = cli()
            .try_get_matches_from([
                "xpn",
                "pack",
                "--in",
                "/work/app",
                "--mode",
                "project",
                "--in_stage",
                "/work/stage",
                "--arch",
                "amd64",
                "--out",
                "/work/dist",
            ])
            .unwrap();
        let first_invocation = invocation(&matches).unwrap();
        let command = from_matches(
            &first_invocation.name,
            &first_invocation.matches,
            Path::new("/work"),
        )
        .unwrap();
        let json = command.canonical_json();
        assert!(json.contains("\"in\": \"/work/app\""));
        assert!(command.canonical_cli().contains("--effective"));
        assert_eq!(command.sha256(), command.sha256());

        let matches = cli()
            .try_get_matches_from(command.canonical_argv())
            .unwrap();
        let invocation = invocation(&matches).unwrap();
        let roundtrip =
            from_matches(&invocation.name, &invocation.matches, Path::new("/other")).unwrap();
        assert_eq!(command.canonical_cli(), roundtrip.canonical_cli());
        assert_eq!(json, roundtrip.canonical_json());

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("pack.json");
        std::fs::write(&path, &json).unwrap();
        let loaded = load("pack", &path, Path::new("/other")).unwrap();
        assert_eq!(json, loaded.canonical_json());
        assert_eq!(command.canonical_cli(), loaded.canonical_cli());
    }

    #[test]
    fn command_spec_help_metadata_matches_fields() {
        let mut names = std::collections::BTreeSet::new();
        for spec in COMMANDS {
            assert!(names.insert(spec.name), "duplicate command {}", spec.name);
            assert!(!spec.about.is_empty(), "{} missing about", spec.name);
            assert!(
                !spec.constraints_help.is_empty(),
                "{} missing constraints_help",
                spec.name
            );
            let mut flags = std::collections::BTreeSet::new();
            for token in spec.required_usage.split_whitespace() {
                let token = token.trim_start_matches('(');
                if let Some(rest) = token.strip_prefix("--") {
                    let flag = rest.trim_end_matches([')', ',', '|']);
                    assert!(
                        spec.fields.iter().any(|field| field.name == flag),
                        "{} usage references unknown --{}",
                        spec.name,
                        flag
                    );
                    flags.insert(flag);
                }
            }
            for field in spec.fields {
                assert!(
                    field.help.trim().len() > 0,
                    "{} field {} missing help",
                    spec.name,
                    field.name
                );
            }
            if spec.name != "graph" {
                assert!(
                    !spec.required_usage.is_empty(),
                    "{} missing required_usage",
                    spec.name
                );
            }
        }
        assert_eq!(names.len(), 26);
    }

    #[test]
    fn cli_help_is_generated_from_command_specs() {
        assert_eq!(
            cli().get_subcommands()
                .filter(|command| command.get_name() != "history")
                .count(),
            23
        );
        assert_eq!(
            cli().find_subcommand("history")
                .unwrap()
                .get_subcommands()
                .count(),
            3
        );
        for spec in COMMANDS {
            let text = if let Some((parent, child)) = spec.name.split_once(' ') {
                assert_eq!(parent, "history");
                let root = cli();
                let history = root.find_subcommand("history").unwrap().clone();
                let mut sub = history.find_subcommand(child).unwrap().clone();
                sub.render_long_help().to_string()
            } else {
                let root = cli();
                let mut sub = root.find_subcommand(spec.name).unwrap().clone();
                sub.render_long_help().to_string()
            };
            assert!(text.contains(spec.about), "{} help misses about", spec.name);
            if !spec.required_usage.is_empty() {
                assert!(
                    text.contains(spec.required_usage),
                    "{} help misses required usage",
                    spec.name
                );
            }
            assert!(
                text.contains(spec.constraints_help),
                "{} help misses constraints",
                spec.name
            );
        }
    }

    #[test]
    fn checked_in_schema_and_defaults_match_command_spec() {
        // W2-R2：command-v2.schema.json 是 3.x 遗留工件，已随 AD-001 删除。
        // 运行时字段规格的权威来源是 COMMANDS；正式协议对象是
        // docs/schemas/command.v4.schema.json（26 命令信封）。
        let document: Value =
            serde_json::from_str(include_str!("../../docs/schemas/command.v4.schema.json"))
                .unwrap();
        let expected = schema_json();
        let expected_variants = expected["oneOf"].as_array().unwrap();
        let mut expected_names: Vec<&str> = expected_variants
            .iter()
            .map(|variant| variant["properties"]["command"]["const"].as_str().unwrap())
            .collect();
        expected_names.sort_unstable();
        let mut actual_names: Vec<&str> = document["properties"]["command"]["enum"]
            .as_array()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap())
            .collect();
        actual_names.sort_unstable();
        assert_eq!(actual_names, expected_names, "命令面与运行时不一致");
        assert_eq!(expected_names.len(), 26, "冻结命令面必须是 26（D11 移除 sign）");
        for (command, text) in [
            (
                "build",
                include_str!("../../docs/examples/commands/build.json"),
            ),
            (
                "pack",
                include_str!("../../docs/examples/commands/pack.json"),
            ),
            (
                "index",
                include_str!("../../docs/examples/commands/index.json"),
            ),
            (
                "resolve",
                include_str!("../../docs/examples/commands/resolve.json"),
            ),
            (
                "bundle",
                include_str!("../../docs/examples/commands/bundle.json"),
            ),
            (
                "install",
                include_str!("../../docs/examples/commands/install.json"),
            ),
        ] {
            let example: Value = serde_json::from_str(text).unwrap();
            assert_eq!(
                example,
                default_value(command).unwrap(),
                "default mismatch: {command}"
            );
        }
    }
}
