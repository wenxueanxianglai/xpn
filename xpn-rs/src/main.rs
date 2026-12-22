mod action;
mod apply;
mod atomic_fs;
mod build;
mod bump;
mod bundle;
mod command;
#[allow(dead_code)]
mod contract;
mod create;
mod deb;
mod deb_builder;
mod deployment_plan;
mod error_catalog;
mod graph;
mod identity;
mod index;
mod install;
mod json_io;
mod lock;
mod log;
mod ownership;
mod pack;
mod persistence;
mod pathguard;
mod plan;
mod preflight;
mod profile;
mod range;
mod resolve;
mod rollback;
mod sign;
mod stage;
mod state;
mod strategy;
mod transaction;
mod transition;
mod trustgate;
mod xpkg;

use command::{CommandKind, EffectiveCommand};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug)]
struct AppError {
    code: String,
    category: String,
    message: String,
    exit_code: i32,
    field: Option<Box<str>>,
    detail: Option<Box<str>>,
    command: Option<Box<str>>,
    retryable: bool,
}

impl AppError {
    fn usage(message: impl Into<String>) -> Self {
        Self::from(command::CommandError::usage(message))
    }

    fn with_command(mut self, command: &str) -> Self {
        self.command = Some(command.into());
        self
    }

    fn with_field(mut self, field: &str) -> Self {
        if self.field.is_none() {
            self.field = Some(field.into());
        }
        self
    }

    fn to_value(&self) -> Value {
        json!({
            "spec": xpkg::SPEC_VERSION,
            "type": "error",
            "code": self.code,
            "category": self.category,
            "command": self.command,
            "field": self.field,
            "detail": self.detail,
            "message": self.message,
            "retryable": self.retryable,
        })
    }
}

impl From<command::CommandError> for AppError {
    fn from(error: command::CommandError) -> Self {
        Self {
            code: error.code,
            category: error.category,
            message: error.message,
            exit_code: error.exit_code,
            field: error.field.map(String::into_boxed_str),
            detail: error.detail.map(String::into_boxed_str),
            command: None,
            retryable: error.retryable,
        }
    }
}

impl From<xpkg::XpkgError> for AppError {
    fn from(error: xpkg::XpkgError) -> Self {
        Self {
            code: error.code,
            category: error.category,
            message: error.message,
            exit_code: 1,
            field: error.field.map(String::into_boxed_str),
            detail: error.detail.map(String::into_boxed_str),
            command: None,
            retryable: error.retryable,
        }
    }
}

impl From<serde_json::Error> for AppError {
    fn from(error: serde_json::Error) -> Self {
        Self::from(xpkg::XpkgError::new_categorized("E_XPKG_INVALID", "invalid_document", error.to_string()))
    }
}

type Result<T> = std::result::Result<T, AppError>;

fn absolute_input(cwd: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    }
}

fn raw_invocation_name() -> Option<String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut index = 0;
    while index < args.len() {
        let arg = args[index].as_str();
        if matches!(arg, "--json" | "--verbose" | "-v" | "--debug") {
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            index += 1;
            continue;
        }
        if arg == "history" {
            for inner in args.iter().skip(index + 1) {
                if !inner.starts_with('-') {
                    return Some(format!("history {}", inner));
                }
            }
            return Some("history".to_string());
        }
        return Some(arg.to_string());
    }
    None
}

fn clap_error_field(error: &clap::Error) -> Option<String> {
    let normalize = |raw: &str| {
        let trimmed = raw.trim().trim_matches(|c| c == '\'' || c == '"');
        let (name, _) = trimmed.split_once('=').unwrap_or((trimmed, ""));
        let name = name.split_whitespace().next().unwrap_or(name);
        name.strip_prefix("--").map(str::to_string)
    };
    for kind in [
        clap::error::ContextKind::InvalidArg,
        clap::error::ContextKind::InvalidValue,
        clap::error::ContextKind::SuggestedArg,
    ] {
        if let Some(value) = error.get(kind) {
            if let Some(name) = normalize(&value.to_string()) {
                if !name.is_empty() {
                    return Some(name);
                }
            }
        }
    }
    let message = error.to_string();
    let first_line = message.lines().next().unwrap_or("");
    for (position, _) in first_line.match_indices("--") {
        let rest = &first_line[position + 2..];
        let name: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
            .collect();
        if !name.is_empty() {
            return Some(name);
        }
    }
    None
}

fn run() -> Result<()> {
    let matches = match command::cli().try_get_matches() {
        Ok(matches) => matches,
        Err(error) => {
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) {
                error
                    .print()
                    .map_err(|error| AppError::usage(error.to_string()))?;
                return Ok(());
            }
            let mut app = AppError::usage(error.to_string());
            if let Some(name) = raw_invocation_name() {
                if command::spec(&name).is_ok() {
                    app = app.with_command(&name);
                }
            }
            if let Some(field) = clap_error_field(&error) {
                app = app.with_field(&field);
            }
            return Err(app);
        }
    };
    let invocation = command::invocation(&matches)?;
    log::set_machine(invocation.json);
    log::set_level(if invocation.debug {
        2
    } else if invocation.verbose {
        1
    } else {
        0
    });
    let cwd = std::env::current_dir().map_err(|error| xpkg::XpkgError::from_io_error("E_FILESYSTEM_FAILED", "filesystem", &error))?;
    if invocation.matches.get_flag("print_default_json") {
        command::print_default(&invocation.name)
            .map_err(|error| AppError::from(error).with_command(&invocation.name))?;
        return Ok(());
    }
    let config = if let Some(path) = invocation.matches.get_one::<String>("load") {
        let path = absolute_input(&cwd, Path::new(path));
        command::load(&invocation.name, &path, &cwd)
            .map_err(|error| AppError::from(error).with_command(&invocation.name))?
    } else {
        command::from_matches(&invocation.name, &invocation.matches, &cwd)
            .map_err(|error| AppError::from(error).with_command(&invocation.name))?
    };
    if invocation.matches.get_flag("print_effective_json") {
        print!("{}", config.canonical_json());
        return Ok(());
    }
    log::verbose(&format!("canonical CLI: {}", config.canonical_cli()));
    log::verbose(&format!("command_sha256: {}", config.sha256()));
    execute(&invocation.name, &config, &cwd, invocation.json)
        .map_err(|error| permission_context(error, &invocation.name, &config))
}

/// 权限错误的 `field` 必须指向真实 CLI 参数或决定路径的参数；
/// 不得对没有 install_root 的命令伪造 install_root。
fn permission_context(
    mut error: AppError,
    command: &str,
    config: &EffectiveCommand,
) -> AppError {
    error = error.with_command(command);
    if error.code == "E_PERMISSION_DENIED" && error.field.is_none() {
        if let Some(field) = permission_field(config, &error.message) {
            error = error.with_field(&field);
        }
    }
    error
}

fn permission_field(config: &EffectiveCommand, message: &str) -> Option<String> {
    if config.path("install_root").is_some() {
        return Some("install_root".to_string());
    }
    for name in [
        "in_stage", "in", "media", "plan", "in_project", "out", "out_dot", "out_png",
        "workdir", "in_profile", "in_build_pointer", "trust",
    ] {
        if let Some(path) = config.path(name) {
            let text = path.to_string_lossy();
            if !text.is_empty() && message.contains(text.as_ref()) {
                return Some(name.to_string());
            }
        }
    }
    None
}

fn execute(name: &str, config: &EffectiveCommand, cwd: &Path, json_output: bool) -> Result<()> {
    match command::spec(name)?.kind {
        CommandKind::Build => execute_build(config, json_output)?,
        CommandKind::Pack => execute_pack(config, json_output)?,
        CommandKind::Index => execute_index(config, json_output)?,
        CommandKind::Resolve => {
            let media = required_path(config, "in")?;
            let out = required_path(config, "out")?;
            let pointer = config.path("in_index_pointer");
            resolve::run_resolve(
                &media,
                Some(&out),
                &config.strings("target"),
                pointer.as_deref(),
                Some(config.to_value()),
            )?;
            if json_output {
                print_action_result(&out.parent().unwrap().join("successful-resolve.json"))?;
            }
        }
        CommandKind::Bundle => {
            let media = required_path(config, "in")?;
            let out = required_path(config, "out")?;
            let profile = config.path("in_profile");
            let pointer = config.path("in_resolve_pointer");
            bundle::run_bundle(
                &media,
                Some(&out),
                profile.as_deref(),
                pointer.as_deref(),
                Some(config.to_value()),
                config.text("profile_mode").as_deref() == Some("builtin"),
            )?;
            if json_output {
                print_action_result(&out.parent().unwrap().join("successful-bundle.json"))?;
            }
        }
        CommandKind::Contract => {
            let media = required_path(config, "in")?;
            let out = required_path(config, "out")?;
            let profile = config.path("in_profile");
            let deployment_id = config.text("deployment_id").unwrap_or_default();
            let created_at = config.text("created_at");
            let path = contract::run_contract(
                &media,
                &out,
                profile.as_deref(),
                &deployment_id,
                created_at.as_deref(),
            )?;
            if json_output {
                let value = crate::action::read_json(&path)?;
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("已生成契约: {}", path.display());
            }
        }
        CommandKind::Plan => {
            let root = required_path(config, "install_root")?;
            pathguard::reject_root_install(&root)?;
            let out = config.path("out");
            let command = config
                .text("plan_command")
                .unwrap_or_else(|| "install".to_string());
            let value = match command.as_str() {
                "remove" => {
                    // CLI-007：remove 计划必须显式 target，不允许隐式全实例删除。
                    let target = config
                        .text("target")
                        .ok_or_else(|| AppError::usage("plan remove 需要 --target").with_field("target"))?;
                    install::plan_remove(
                        &root,
                        &target,
                        config.boolean("allow_breaking_deps"),
                        config.boolean("purge_conffiles"),
                    )?
                }
                "undo" => install::plan_undo(&root, config.boolean("allow_breaking_deps"))?,
                _ => {
                    let input = required_path(config, "in")?;
                    let overrides = strategy_overrides(config)?;
                    serde_json::to_value(deployment_plan::run_plan(
                        &input, &root, None, &overrides,
                    )?)?
                }
            };
            if let Some(path) = out.as_deref() {
                crate::action::write_json_atomic(path, &value)?;
            }
            match out {
                Some(path) if !json_output => println!("已生成计划: {}", path.display()),
                _ => println!("{}", serde_json::to_string_pretty(&value)?),
            }
        }
        CommandKind::Apply => {
            let plan = required_path(config, "in")?;
            let media = config.path("media");
            let plan_body = crate::json_io::read_strict_json_for(&plan, "E_PLAN_INVALID", "plan")?;
            let plan_root = plan_body["install_root"].as_str().map(PathBuf::from);
    let plan_sha = xpkg::sha256_file(&plan).unwrap_or_default();
    let media_path = media
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    let media_sha = media
        .as_deref()
        .map(media_operation_identity)
        .unwrap_or_default();
    let operation_key = format!(
        "apply:{}:{}:{}:{}:{}",
        plan.display(),
        plan_sha,
        media_path,
        media_sha,
        config.boolean("allow_breaking_deps")
    );
    let result = match run_with_transaction_retries(plan_root.as_deref(), &operation_key, || {
            apply::run_apply(
                &plan,
                media.as_deref(),
                config.boolean("allow_breaking_deps"),
            )
        }) {
                Ok(result) => result,
                Err(error) => {
                    // T-DEC-02/E-DEC-01：前置/信任失败零副作用；进入事务后的失败记录档案。
                    if !error.is_trust_gate() && !error.is_preflight() {
                        if let Some(root) = plan_root {
                            let db = state::StateDb::at(&root);
                            let _ = transaction::record_failure(&db, &error);
                        }
                    }
                    return Err(error.into());
                }
            };
            if json_output {
                println!("{}", serde_json::to_string_pretty(&result)?);
            } else {
                println!("已执行计划: {}", plan.display());
            }
        }
        CommandKind::Verify => {
            let input = required_path(config, "in")?;
            let trust_path = config.path("trust");
            // V-DEC-02：按内容识别 media/plan（不再仅凭 .json 扩展名），只读输出目标验证结果。
            let (is_plan, subject_error) = match verify_subject_is_plan(&input) {
                Ok(value) => (value, None),
                Err(error) => (false, Some(error)),
            };
            let outcome: Result<Value> = if let Some(error) = subject_error {
                Err(error)
            } else {
                (|| -> Result<Value> {
            Ok(if is_plan {
                let plan = deployment_plan::Plan::load_validated(&input)?;
                // V-DEC-01/03：verify 仍消费并校验 plan 签名（策略 required/optional）；
                // V-DEC-02 输出不携带签名字段。
                let trust = sign::load_trust(trust_path.as_deref())?;
                let sidecar = input.with_extension("json.sig");
                if sidecar.is_file() {
                    let envelope = sign::read_envelope(&sidecar)?;
                    sign::verify_plan(&input, &envelope, &trust)?;
                } else if trust.plan_signature.mode == "required" {
                    return Err(xpkg::XpkgError::trust_gate(
                        "计划缺少签名且信任策略要求计划签名(required)".to_string(),
                    )
                    .into());
                }
                let mut checks = serde_json::Map::new();
                checks.insert("structure".into(), json!(true));
                checks.insert("content".into(), json!(true));
                checks.insert("contract".into(), json!(plan.contract.is_some()));
                checks.insert("packages".into(), json!(false));
                checks.insert("manifest".into(), json!(false));
                checks.insert("path".into(), json!(false));
                let mut result = json!({
                    "spec": "xpn/4",
                    "type": "verify-result",
                    "subject_type": "plan",
                    "scope": "structure",
                    "status": "verified",
                    "plan_digest": plan.plan_digest,
                    "checks": Value::Object(checks),
                });
                if let Some(contract) = &plan.contract {
                    result["contract"] = json!({"sha256": contract.sha256, "digest": contract.digest});
                }
                if let Some(deployment_id) = &plan.deployment_id {
                    result["deployment_id"] = json!(deployment_id);
                }
                if let Some(media) = &plan.media {
                    if let Some(sha) = &media.sha256 {
                        result["media_sha256"] = json!(sha);
                    }
                }
                result
            } else {
                let verified =
                    trustgate::TrustGate::with_trust_path(trust_path.as_deref())?.open(&input)?;
                let contract = verified.contract()?;
                let checks = json!({
                    "structure": true,
                    "content": true,
                    "contract": true,
                    "packages": true,
                    "manifest": true,
                    "path": true,
                });
                json!({
                    "spec": "xpn/4",
                    "type": "verify-result",
                    "subject_type": "media",
                    "scope": "full",
                    "status": "verified",
                    "deployment_id": verified.deployment_key(),
                    "media_sha256": verified.media_sha256(),
                    "contract": {
                        "sha256": verified.contract_sha256()?,
                        "digest": contract.digest,
                    },
                    "checks": checks,
                })
            })
            })()
            };
            let value = match outcome {
                Ok(value) => value,
                Err(error) => {
                    if json_output {
                        let failed = json!({
                            "spec": xpkg::SPEC_VERSION,
                            "type": "verify-result",
                            "subject_type": if is_plan { "plan" } else { "media" },
                            "scope": if is_plan { "structure" } else { "full" },
                            "status": "failed",
                            "checks": {
                                "structure": false,
                                "content": false,
                                "contract": false,
                                "packages": false,
                                "manifest": false,
                                "path": false,
                            },
                            "error": error.to_value(),
                        });
                        println!("{}", serde_json::to_string_pretty(&failed)?);
                    }
                    return Err(error);
                }
            };
            if json_output {
                println!("{}", serde_json::to_string_pretty(&value)?);
            } else {
                println!("{}", value["status"].as_str().unwrap_or("unknown"));
            }
        }
        CommandKind::Check => {
            if config.boolean("installed") || config.path("in").is_none() {
                let root = required_path(config, "install_root")?;
                pathguard::reject_root_install(&root)?;
                install::run_check_installed(&root, json_output)?;
            } else {
                execute_install(name, config, true, json_output)?;
            }
        }
        CommandKind::Install => execute_install_plan(config, json_output)?,
        CommandKind::Deploy => execute_install(name, config, false, json_output)?,
        CommandKind::Stage => {
            let plan = required_path(config, "in")?;
            let media = required_path(config, "media")?;
            let out = required_path(config, "out")?;
            let staged = stage::run_stage(&plan, &media, &out)?;
            if json_output {
                print_json(&staged.manifest);
            } else {
                println!("已生成 stage-manifest: {}", staged.manifest_path.display());
            }
        }
        CommandKind::Strategy => {
            let manifest = required_path(config, "in")?;
            let out = required_path(config, "out")?;
            let strategy = config.text("strategy").unwrap_or_else(|| "tar".to_string());
            let built = strategy::run_strategy(&manifest, &out, &strategy)?;
            if json_output {
                print_json(&built.manifest);
            } else {
                println!(
                    "已生成 artifact-manifest: {}",
                    built.manifest_path.display()
                );
            }
        }
        CommandKind::Create => {
            let project_name = config.text("name").unwrap();
            let project_type = config.text("project_type").unwrap();
            let codename = config.text("codename").unwrap();
            let out = required_path(config, "out")?;
            if out.file_name().and_then(|value| value.to_str()) != Some(project_name.as_str()) {
                return Err(AppError::usage("create.out 的目录名必须与 name 一致"));
            }
            create::run_create(
                &project_name,
                &project_type,
                out.parent(),
                &codename,
                !config.boolean("no_git"),
            )?;
            if json_output {
                print_json(&json!({
                    "spec": xpkg::SPEC_VERSION,
                    "type": "create-result",
                    "status": "success",
                    "outputs": {"project": out},
                }));
            }
        }
        CommandKind::Bump => {
            let source = required_path(config, "in")?;
            let part = config.text("part");
            let set = config.text("set");
            bump::run_bump(&source, part.as_deref(), set.as_deref())?;
            if json_output {
                let manifest = xpkg::load_xpkg(&source.join("xpkg.json"))?;
                print_json(&json!({
                    "spec": xpkg::SPEC_VERSION,
                    "type": "bump-result",
                    "status": "success",
                    "outputs": {"project": source, "version": manifest.version},
                }));
            }
        }
        CommandKind::Graph => execute_graph(config, cwd, json_output)?,
        CommandKind::Unbundle | CommandKind::Unpack => {
            let input = required_path(config, "in")?;
            let out = required_path(config, "out")?;
            let overwrite = config.boolean("overwrite");
            let mut mappings = Vec::new();
            for item in config.strings("map") {
                let (from, to) = item
                    .split_once(':')
                    .ok_or_else(|| AppError::usage("map 需要 from:to"))?;
                mappings.push((from.to_string(), to.to_string()));
            }
            let layout_prefix = match config.path("from_profile") {
                Some(path) => {
                    let profile = crate::profile::Profile::load(Some(&path))?;
                    Some(profile.rootdir.clone())
                }
                None => None,
            };
            let mut substitutions = Vec::new();
            let mut plan_select = None;
            let mut plan_owners = std::collections::BTreeMap::new();
            if let Some(path) = config.path("from_plan") {
                let plan = deployment_plan::Plan::load_validated(&path)?;
                if plan.command != "install" {
                    return Err(AppError::usage("--from_plan 仅接受 install 计划"));
                }
                if plan.actions.len() != 1 {
                    return Err(AppError::usage("--from_plan 需要单实例计划（恰好一个 action）"));
                }
                let action = &plan.actions[0];
                let mut select = Vec::new();
                let mut owners = std::collections::BTreeMap::new();
                for entry in &action.entries {
                    select.push(format!("payload/{}", entry.path));
                    owners.insert(
                        format!("payload/{}", entry.path),
                        (entry.uid, entry.gid),
                    );
                }
                plan_select = Some(select);
                plan_owners = owners;
                if config.boolean("substitute") {
                    let prefix = action.logical_prefix.as_str();
                    let instance = action.instance_id.as_str();
                    let scope = xpkg::instance_scope(instance).unwrap_or("");
                    let libdir = format!("{}/lib", prefix.trim_end_matches('/'));
                    substitutions = vec![
                        (b"@XPN_PREFIX@".to_vec(), prefix.as_bytes().to_vec()),
                        (b"@XPN_INSTANCE_ID@".to_vec(), instance.as_bytes().to_vec()),
                        (b"@XPN_SCOPE@".to_vec(), scope.as_bytes().to_vec()),
                        (
                            b"@XPN_INSTANCE_PREFIX@".to_vec(),
                            prefix.as_bytes().to_vec(),
                        ),
                        (b"@XPN_INSTANCE_LIBDIR@".to_vec(), libdir.into_bytes()),
                    ];
                }
            }
            let from_plan = plan_select.is_some();
            let options = bundle::UnpackOptions {
                layout: config.text("layout").unwrap_or_else(|| "media".to_string()),
                select: plan_select.unwrap_or_else(|| config.strings("select")),
                exclude: config.strings("exclude"),
                on_missing: config
                    .text("on_missing")
                    .unwrap_or_else(|| "error".to_string()),
                on_extra: if from_plan {
                    "ignore".to_string()
                } else {
                    config
                        .text("on_extra")
                        .unwrap_or_else(|| "warn".to_string())
                },
                dirs: config.text("dirs").unwrap_or_else(|| "create".to_string()),
                empty_dirs: config
                    .text("empty_dirs")
                    .unwrap_or_else(|| "keep".to_string()),
                strip_prefix: config.strings("strip_prefix").into_iter().next(),
                mode_source: config
                    .text("mode_source")
                    .unwrap_or_else(|| "archive".to_string()),
                map: mappings,
                layout_prefix,
                substitutions,
                apply_owner: config.boolean("apply_owner"),
                owners: plan_owners,
            };
            let report = if name == "unbundle" {
                bundle::run_unbundle_report(&input, Some(&out), overwrite, &options)?
            } else {
                bundle::run_unpack_report(&input, Some(&out), overwrite, &options)?
            };
            if json_output {
                // PD-005：只读放宽必须显式输出 unsigned/unverified，不能当作可信安装。
                let mut warnings = Vec::new();
                match report.trust {
                    bundle::ExtractTrust::Verified => {}
                    bundle::ExtractTrust::Unsigned => {
                        warnings.push("介质未签名：只读解包不等于可信安装（unsigned）".to_string())
                    }
                    bundle::ExtractTrust::Unverified => warnings
                        .push("来源未验证：只读解包不等于可信安装（unverified）".to_string()),
                }
                print_json(&json!({
                    "spec": xpkg::SPEC_VERSION,
                    "type": "unpack-result",
                    "command": name,
                    "in": input,
                    "out": report.directory,
                    "files": report.files,
                    "links": report.links,
                    "warnings": warnings,
                }));
            }
        }
        CommandKind::Remove => {
            let root = required_path(config, "install_root")?;
            pathguard::reject_root_install(&root)?;
            let target = config.text("target").unwrap();
            if config.boolean("dry_run") {
                let plan = install::plan_remove(
                    &root,
                    &target,
                    config.boolean("allow_breaking_deps"),
                    config.boolean("purge_conffiles"),
                )?;
                print_plan_or_human(&plan, json_output, "卸载计划(dry-run,未改动)")?;
            } else {
                let db = state::StateDb::at(&root);
                // REV-008：remove 不创建状态目录；没有既有状态直接拒绝。
                if !db.dir.is_dir() {
                    return Err(xpkg::XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!(
                        "安装根没有可卸载状态，拒绝创建: {}",
                        db.dir.display()
                    ))
                    .into());
                }
                // 负责人决策 §2.2：先获取互斥锁，失败立即拒绝、不等待。
                let (_state_lock, _) = crate::transaction::lock_recover(&db)?;
                if !db.has_state() {
                    return Err(xpkg::XpkgError::new_categorized("E_INSTALL_FAILED", "install", format!(
                        "安装根没有可卸载状态，拒绝创建: {}",
                        db.dir.display()
                    ))
                    .into());
                }
                let operation_key = format!(
                    "remove:{}:{}:{}:{}",
                    root.display(),
                    target,
                    config.boolean("allow_breaking_deps"),
                    config.boolean("purge_conffiles")
                );
                let outcome = match run_with_transaction_retries(Some(root.as_path()), &operation_key, || {
                    install::remove_with_history(
                        &db,
                        &root,
                        &target,
                        config.boolean("allow_breaking_deps"),
                        config.boolean("purge_conffiles"),
                        Some(&config.to_value()),
                    )
                }) {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        transaction::record_failure(&db, &error)
                            .map_err(|record| xpkg::coded_err("E_RECOVERY_SNAPSHOT_INVALID", "recovery", None, format!("{};{}", error, record)))?;
                        return Err(error.into());
                    }
                };
                if json_output {
                    print_json(&json!({
                        "spec": xpkg::SPEC_VERSION,
                        "type": "remove-result",
                        "command": "remove",
                        "install_root": root.to_string_lossy(),
                        "revision": db.revision()?,
                        "removed": outcome.removed,
                        "kept": outcome.kept,
                        "external_effects": outcome.external_effects,
                    }));
                } else {
                    crate::info!(
                        "已卸载 {}：删除 {} 个对象，保留 {} 个对象",
                        target,
                        outcome.removed.len(),
                        outcome.kept.len()
                    );
                }
            }
        }
        CommandKind::Undo => {
            let root = required_path(config, "install_root")?;
            pathguard::reject_root_install(&root)?;
            if config.boolean("dry_run") {
                let plan = install::plan_undo(&root, config.boolean("allow_breaking_deps"))?;
                print_plan_or_human(&plan, json_output, "撤销计划(dry-run,未改动)")?;
            } else {
                let db = state::StateDb::at(&root);
                let operation_key = format!(
                    "undo:{}:{}",
                    root.display(),
                    config.boolean("allow_breaking_deps")
                );
                let restored = run_with_transaction_retries(Some(root.as_path()), &operation_key, || {
                    install::run_undo(
                        &root,
                        Some(&config.to_value()),
                        config.boolean("allow_breaking_deps"),
                    )
                })?;
                if json_output {
                    print_install_result(&db)?;
                } else {
                    crate::info!("已撤销: {}", restored.join(", "));
                }
            }
        }
        CommandKind::Show => {
            let root = required_path(config, "install_root")?;
            install::run_show(&root, &config.text("target").unwrap(), json_output)?;
        }
        CommandKind::List => {
            let root = required_path(config, "install_root")?;
            install::run_list(&root, json_output)?;
        }
        CommandKind::HistoryList => {
            let root = required_path(config, "install_root")?;
            let db = state::StateDb::at(&root);
            let pending = transaction::pending_operations(&db)?;
            if !pending.is_empty() {
                eprintln!(
                    "  警告:存在未完成操作(需恢复/状态未定): {}",
                    pending.join(", ")
                );
            }
            let history = transaction::history_list(&db)?;
            if json_output {
                print_json(&json!({
                    "spec": xpkg::SPEC_VERSION,
                    "type": "history-list",
                    "operations": history,
                }));
            } else {
                for operation in history {
                    crate::info!(
                        "{}  {}  {}  {}",
                        operation["operate_id"].as_str().unwrap_or("?"),
                        operation["status"].as_str().unwrap_or("?"),
                        operation["kind"].as_str().unwrap_or("operation"),
                        operation["source"].as_str().unwrap_or("-")
                    );
                }
            }
        }
        CommandKind::HistoryShow => {
            let root = required_path(config, "install_root")?;
            let db = state::StateDb::at(&root);
            let pending = transaction::pending_operations(&db)?;
            if !pending.is_empty() {
                eprintln!(
                    "  警告:存在未完成操作(需恢复/状态未定): {}",
                    pending.join(", ")
                );
            }
            let id = config.text("operate_id").unwrap();
            let history = transaction::history_show(&db, &id)?;
            if json_output {
                print_json(&history);
            } else {
                crate::info!(
                    "{}  {}  {}",
                    history["operation"]["operate_id"].as_str().unwrap_or(&id),
                    history["operation"]["status"].as_str().unwrap_or("?"),
                    history["operation"]["kind"].as_str().unwrap_or("operation")
                );
            }
        }
        CommandKind::HistoryDiff => {
            let root = required_path(config, "install_root")?;
            let db = state::StateDb::at(&root);
            let pending = transaction::pending_operations(&db)?;
            if !pending.is_empty() {
                eprintln!(
                    "  警告:存在未完成操作(需恢复/状态未定): {}",
                    pending.join(", ")
                );
            }
            let id = config.text("operate_id").unwrap();
            let changes = transaction::history_diff(&db, &id)?;
            if json_output {
                print_json(&changes);
            } else {
                for change in changes["items"].as_array().into_iter().flatten() {
                    crate::info!(
                        "{}  {}  {} -> {}  {} -> {}  files {} -> {}",
                        change["instance_id"].as_str().unwrap_or("?"),
                        change["action"].as_str().unwrap_or("?"),
                        change["old_version"].as_str().unwrap_or("-"),
                        change["new_version"].as_str().unwrap_or("-"),
                        change["old_strategy"].as_str().unwrap_or("-"),
                        change["new_strategy"].as_str().unwrap_or("-"),
                        change["old_file_count"].as_u64().unwrap_or(0),
                        change["new_file_count"].as_u64().unwrap_or(0)
                    );
                }
            }
        }
    }
    Ok(())
}

fn execute_build(config: &EffectiveCommand, json_output: bool) -> Result<()> {
    let input = required_path(config, "in")?;
    let workdir = required_path(config, "workdir")?;
    let output = required_path(config, "out")?;
    let jobs = config.integer("jobs");
    let projects = if config.text("mode").as_deref() == Some("project") {
        vec![input.clone()]
    } else {
        config.paths("in_project")
    };
    let stages = build::run_build_selected(&build::BuildSelection {
        projects: &projects,
        workdir: &workdir,
        output_root: &output,
        jobs,
        command: Some(config.to_value()),
    })?;
    let mut results = Vec::new();
    let mut raw_outputs = Vec::new();
    for stage in stages {
        let manifest = stage.0.join("xpkg.json");
        let manifest = xpkg::load_xpkg(&manifest)?;
        let pointer = output
            .join("build")
            .join(&manifest.name)
            .join(&manifest.version)
            .join(xpkg::default_build_id(&manifest))
            .join("successful.json");
        let result = action_result(&pointer)?;
        raw_outputs.push(result["outputs"].clone());
        results.push(result);
    }
    let mut build_result = aggregate_operation_result("build", config, results.clone());
    build_result["type"] = json!("build-result");
    if results.len() == 1 {
        if let Some(output_value) = raw_outputs.first().and_then(Value::as_object) {
            for (key, value) in output_value {
                build_result[key] = value.clone();
            }
        }
    }
    let result_path = output.join("build-result.json");
    action::write_json_atomic(&result_path, &build_result)?;
    if json_output {
        print_json(&aggregate_operation_result("build", config, results));
    }
    Ok(())
}

/// AD-043：多结果统一 `operation-result` + `outputs.results[]`，不再输出
/// 顶级 `operation-results`。
fn aggregate_operation_result(
    command: &str,
    config: &EffectiveCommand,
    results: Vec<Value>,
) -> Value {
    let operate_id = results
        .last()
        .and_then(|result| result["operate_id"].as_str())
        .unwrap_or("aggregate");
    json!({
        "spec": xpkg::SPEC_VERSION,
        "type": "operation-result",
        "operate_id": operate_id,
        "command": command,
        "status": "success",
        "stage": "finished",
        "command_sha256": config.sha256(),
        "outputs": {"results": results},
        "external_effects": [],
    })
}

fn strategy_overrides(config: &EffectiveCommand) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    for item in config.strings("strategy_for") {
        let (key, value) = item
            .split_once('=')
            .ok_or_else(|| AppError::usage("strategy_for 需要 instance=tar|deb"))?;
        if !["tar", "deb"].contains(&value) {
            return Err(AppError::usage("strategy_for 策略仅支持 tar/deb"));
        }
        map.insert(key.to_string(), value.to_string());
    }
    Ok(map)
}

fn execute_pack(config: &EffectiveCommand, json_output: bool) -> Result<()> {
    let input = required_path(config, "in")?;
    let out = required_path(config, "out")?;
    let projects = if config.text("mode").as_deref() == Some("project") {
        vec![input.clone()]
    } else {
        config.paths("in_project")
    };
    let stage = config.path("in_stage");
    let build_pointer = config.path("in_build_pointer");
    let arch = config.text("arch").unwrap();
    let mut results = Vec::new();
    for project in projects {
        pack::run_pack(&pack::PackOptions {
            source: &project,
            stage: stage.as_deref(),
            build_pointer: build_pointer.as_deref(),
            command: Some(config.to_value()),
            arch: &arch,
            out_dir: Some(&out),
            build_environment_sha256: None,
        })?;
        if json_output {
            let manifest = xpkg::load_xpkg(&project.join("xpkg.json"))?;
            let pointer = out
                .parent()
                .unwrap()
                .join("pack")
                .join(&manifest.name)
                .join(&manifest.version)
                .join(xpkg::default_build_id(&manifest))
                .join("successful.json");
            results.push(action_result(&pointer)?);
        }
    }
    if json_output {
        print_json(&aggregate_operation_result("pack", config, results));
    }
    Ok(())
}

fn execute_index(config: &EffectiveCommand, json_output: bool) -> Result<()> {
    let out = required_path(config, "out")?;
    let merge = config.text("mode").as_deref() == Some("merge");
    let dist = if merge {
        out.parent().unwrap().join("dist")
    } else {
        required_path(config, "in")?
    };
    let release = match (
        config.text("release_name"),
        config.text("release_version"),
        config.text("release_codename"),
    ) {
        (Some(name), Some(version), Some(codename)) => {
            xpkg::parse_version(&version)?;
            Some((name, version, codename))
        }
        _ => None,
    };
    let env_dir = config.path("in_env_dir");
    let source_id = config.text("source_id");
    let sources = config.paths("in_repo");
    let pointers = config.paths("in_pack_pointer");
    index::run_index(&index::IndexOptions {
        dist_dir: &dist,
        release,
        no_release: config.boolean("no_release"),
        allow_external_dependencies: config.boolean("allow_external_deps"),
        out_file: Some(&out),
        env_dir: env_dir.as_deref(),
        source_id: source_id.as_deref(),
        sources: &sources,
        pack_pointers: &pointers,
        command: Some(config.to_value()),
    })?;
    if json_output {
        print_action_result(&out.parent().unwrap().join("successful-index.json"))?;
    }
    Ok(())
}

fn execute_graph(config: &EffectiveCommand, _cwd: &Path, json_output: bool) -> Result<()> {
    let input = config.path("in");
    let dot = config.path("out_dot");
    let png = config.path("out_png");
    let root = required_path(config, "install_root")?;
    let installed = config.boolean("installed") || input.is_none();
    if installed {
        let db = state::StateDb::at(&root);
        crate::ownership::validate_state_storage(&db)?;
        let state = db.load()?;
        if !state.packages.is_empty() || config.boolean("installed") {
            let dependencies: BTreeMap<String, Vec<String>> = state
                .packages
                .iter()
                .map(|(name, info)| (name.clone(), info.dependencies.keys().cloned().collect()))
                .collect();
            graph::export_graph(&dependencies, dot.as_deref(), png.as_deref())?;
            if json_output {
                print_json(&graph::graph_value_with_exports(
                    &dependencies,
                    dot.as_deref(),
                    png.as_deref(),
                )?);
            } else if dependencies.is_empty() {
                crate::info!("(无包)");
            } else {
                graph::print_graph(&dependencies);
            }
            return Ok(());
        }
    }
    let value = graph::run_graph(input.as_deref(), dot.as_deref(), png.as_deref())?;
    if json_output {
        print_json(&value);
    }
    Ok(())
}

const MAX_CONSECUTIVE_FAILURES: u32 = 3;

fn failure_attempts_path(db: &state::StateDb) -> PathBuf {
    db.dir.join("failure-attempts.json")
}

fn read_failure_attempts(db: &state::StateDb) -> xpkg::Result<Option<(u32, bool, String)>> {
    let path = failure_attempts_path(db);
    if !path.is_file() {
        return Ok(None);
    }
    let value = crate::action::read_json(&path).map_err(|error| {
        xpkg::XpkgError::new_categorized(
            "E_RECOVERY_SNAPSHOT_INVALID",
            "recovery",
            format!(
                "failure-attempts 档案损坏，按 fail-closed 拒绝: {}: {}",
                path.display(),
                error.message
            ),
        )
        .fail_closed()
    })?;
    let attempts = value["attempts"].as_u64().ok_or_else(|| {
        xpkg::XpkgError::new_categorized(
            "E_RECOVERY_SNAPSHOT_INVALID",
            "recovery",
            format!(
                "failure-attempts 缺少合法 attempts: {}",
                path.display()
            ),
        )
        .fail_closed()
    })? as u32;
    let operation = value["operation"].as_str().unwrap_or("").to_string();
    Ok(Some((
        attempts,
        value["completed"].as_bool().unwrap_or(false),
        operation,
    )))
}

fn write_failure_attempts(
    db: &state::StateDb,
    attempts: u32,
    completed: bool,
    operation: &str,
) -> xpkg::Result<()> {
    if !db.dir.is_dir() {
        return Ok(());
    }
    crate::action::write_json_atomic(
        &failure_attempts_path(db),
        &json!({
            "spec": xpkg::SPEC_VERSION,
            "type": "failure-attempts",
            "attempts": attempts,
            "completed": completed,
            "operation": operation,
        }),
    )
}

fn clear_failure_attempts(db: &state::StateDb) {
    let path = failure_attempts_path(db);
    if path.is_file() {
        let _ = std::fs::remove_file(path);
    }
}

fn operation_dir_count(db: &state::StateDb) -> usize {
    std::fs::read_dir(db.dir.join("operations"))
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false))
        .count()
}

/// T-DEC-03：新操作身份需要包含介质内容，避免同路径介质内容变化后沿用旧失败计数。
fn media_operation_identity(media: &Path) -> String {
    if media.is_file() {
        return xpkg::sha256_file(media).unwrap_or_default();
    }
    let mut parts = String::new();
    for name in [
        "contract.json",
        "xp_index.json",
        "xp_lock.json",
        "media.json",
        "xprofile.json",
    ] {
        let path = media.join(name);
        if path.is_file() {
            if let Ok(digest) = xpkg::sha256_file(&path) {
                parts.push_str(&format!("{}:{}\n", name, digest));
            }
        }
    }
    if parts.is_empty() {
        String::new()
    } else {
        xpkg::sha256_bytes(parts.as_bytes())
    }
}

fn install_strategy_identity(
    strategy: &Option<String>,
    overrides: &BTreeMap<String, String>,
) -> String {
    let value = json!({"strategy": strategy, "overrides": overrides});
    xpkg::sha256_bytes(serde_json::to_string(&value).unwrap_or_default().as_bytes())
}

/// T-DEC-03：事务进入后的失败按目标 Plan/实际记录比较重试，持久化连续失败计数；
/// 连续失败 1～2 次重试，达到 3 次（第 3 次连续失败）即退回（内层事务 recover）；
/// 成功后计数清零；新操作重新计数；前置/信任失败零重试。
fn run_with_transaction_retries<T, F>(
    root: Option<&Path>,
    operation_key: &str,
    mut action: F,
) -> xpkg::Result<T>
where
    F: FnMut() -> xpkg::Result<T>,
{
    let Some(root) = root else {
        return action();
    };
    let db = state::StateDb::at(root);
    let mut attempts = match read_failure_attempts(&db)? {
        Some((count, false, key)) if key == operation_key => count,
        Some(_) | None => {
            clear_failure_attempts(&db);
            0
        }
    };
    loop {
        let before = operation_dir_count(&db);
        match action() {
            Ok(value) => {
                clear_failure_attempts(&db);
                return Ok(value);
            }
            Err(error) => {
                if error.is_trust_gate() || error.is_preflight() || error.is_fail_closed() {
                    return Err(error);
                }
                if operation_dir_count(&db) <= before {
                    // 未进入事务（计划/前置失败）：零重试、不写失败计数。
                    return Err(error);
                }
                attempts = attempts.saturating_add(1);
                let reached = attempts >= MAX_CONSECUTIVE_FAILURES;
                write_failure_attempts(&db, attempts, reached, operation_key)?;
                if let Err(record_error) = transaction::record_failure(&db, &error) {
                    return Err(xpkg::coded_err(
                        "E_RECOVERY_SNAPSHOT_INVALID",
                        "recovery",
                        None,
                        format!(
                            "失败档案写入失败: {}（原始错误: {}）",
                            record_error.message, error.message
                        ),
                    ));
                }
                if reached {
                    return Err(error);
                }
            }
        }
    }
}

fn execute_install_plan(config: &EffectiveCommand, json_output: bool) -> Result<()> {
    let plan = required_path(config, "in")?;
    let media = required_path(config, "media")?;
    let target = config
        .text("target")
        .ok_or_else(|| AppError::usage("install 需要 target"))?;
    let plan_body = crate::json_io::read_strict_json_for(&plan, "E_PLAN_INVALID", "plan")?;
    let plan_root = plan_body["install_root"].as_str().map(PathBuf::from);
    let plan_sha = xpkg::sha256_file(&plan).unwrap_or_default();
    let media_sha = media_operation_identity(&media);
    let operation_key = format!(
        "install-plan:{}:{}:{}:{}:{}",
        plan.display(),
        plan_sha,
        target,
        media.display(),
        media_sha
    );
    let result = match run_with_transaction_retries(plan_root.as_deref(), &operation_key, || {
        install::install_from_plan(&plan, &target, &media)
    }) {
        Ok(result) => result,
        Err(error) => {
            // TrustGate/preflight 失败必须在任何状态副作用之前返回；
            // 只有已进入业务执行阶段的失败才记录 operation。
            if !error.is_trust_gate() && !error.is_preflight() {
                if let Some(root) = plan_root {
                    let db = state::StateDb::at(&root);
                    let _ = transaction::record_failure(&db, &error);
                }
            }
            return Err(error.into());
        }
    };
    if json_output {
        print_json(&result);
    } else {
        crate::info!(
            "已安装 {} ({})",
            result["instance_id"].as_str().unwrap_or(""),
            result["action"].as_str().unwrap_or("")
        );
    }
    Ok(())
}

fn execute_install(
    name: &str,
    config: &EffectiveCommand,
    dry_run: bool,
    json_output: bool,
) -> Result<()> {
    let media = required_path(config, "in")?;
    let root = required_path(config, "install_root")?;
    let profile = config.path("in_profile");
    let (strategy, overrides) = parse_strategies(config)?;
    let bundle_pointer = config.path("in_bundle_pointer");
    let media_sha = media_operation_identity(&media);
    let strategy_sha = install_strategy_identity(&strategy, &overrides);
    let profile_path = profile
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_default();
    let bundle_pointer_path = bundle_pointer
        .as_ref()
        .map(|path| {
            let sha = xpkg::sha256_file(path).unwrap_or_default();
            format!("{}:{}", path.display(), sha)
        })
        .unwrap_or_default();
    let operation_key = format!(
        "{}:{}:{}:{}:{}:{}:{}",
        name,
        media.display(),
        media_sha,
        root.display(),
        strategy_sha,
        profile_path,
        bundle_pointer_path
    );
    let result = run_with_transaction_retries(Some(root.as_path()), &operation_key, || {
        install::install(&install::InstallOptions {
            media: &media,
            strategy: strategy.clone(),
            overrides: overrides.clone(),
            install_root: &root,
            only_check: dry_run,
            bundle_pointer: bundle_pointer.as_deref(),
            json_plan: json_output,
            profile_path: profile.as_deref(),
        })
    });
    let plan = match result {
        Ok(plan) => plan,
        Err(error) => {
            // TrustGate 失败必须先于状态副作用：不记录 history、不写 operation。
            if ["install", "deploy"].contains(&name)
                && !dry_run
                && !error.is_trust_gate()
                && !error.is_preflight()
            {
                let db = state::StateDb::at(&root);
                transaction::record_failure(&db, &error)
                    .map_err(|record| xpkg::coded_err("E_RECOVERY_SNAPSHOT_INVALID", "recovery", None, format!("{};{}", error, record)))?;
            }
            return Err(error.into());
        }
    };
    if dry_run {
        if !json_output {
            print_plan_entries(&plan);
            crate::info!("可安装:介质完整,前置项、路径和安装计划满足");
        }
    } else if json_output {
        print_install_result(&state::StateDb::at(&root))?;
    }
    Ok(())
}

fn parse_strategies(
    config: &EffectiveCommand,
) -> Result<(Option<String>, BTreeMap<String, String>)> {
    let mut overrides = BTreeMap::new();
    for item in config.strings("strategy_for") {
        let (instance, strategy) = item
            .split_once('=')
            .ok_or_else(|| AppError::usage("strategy_for 需要 <instance=tar|deb>"))?;
        if instance.is_empty() || !["tar", "deb"].contains(&strategy) {
            return Err(AppError::usage(format!("非法 strategy_for: {}", item)));
        }
        if overrides
            .insert(instance.to_string(), strategy.to_string())
            .is_some()
        {
            return Err(AppError::usage(format!("实例策略重复: {}", instance)));
        }
    }
    Ok((config.text("strategy"), overrides))
}

fn required_path(config: &EffectiveCommand, name: &str) -> Result<PathBuf> {
    config
        .path(name)
        .ok_or_else(|| AppError::usage(format!("{} 必须有确定路径", name)))
}

fn print_json(value: &Value) {
    println!("{}", serde_json::to_string_pretty(value).unwrap());
}

fn action_result(pointer: &Path) -> Result<Value> {
    let pointer = action::pointer(pointer)?;
    let operation = PathBuf::from(
        pointer["operation"]
            .as_str()
            .ok_or_else(|| AppError::usage("成功指针缺少 operation"))?,
    );
    let operation_record = action::read_json(&operation)?;
    if operation_record != pointer["record"] {
        return Err(xpkg::XpkgError::new_categorized("E_RECOVERY_SNAPSHOT_INVALID", "recovery", "成功指针与磁盘 operation 记录不一致".to_string()).into());
    }
    let result_path = operation
        .parent()
        .ok_or_else(|| xpkg::XpkgError::new_categorized("E_RECOVERY_SNAPSHOT_INVALID", "recovery", "成功指针 operation 路径缺少目录".to_string()))?
        .join("result.json");
    if !result_path.is_file() {
        return Err(xpkg::XpkgError::new_categorized("E_RECOVERY_SNAPSHOT_INVALID", "recovery", format!("操作结果档案缺失: {}", result_path.display())).into());
    }
    let result = action::read_json(&result_path)?;
    if result["spec"] != xpkg::SPEC_VERSION
        || result["type"] != "operation-result"
        || result["operate_id"] != pointer["operate_id"]
        || !matches!(result["status"].as_str(), Some("success" | "skipped"))
        || result["stage"] != "finished"
        || result["outputs"] != pointer["output"]
        || result["error"] != Value::Null
    {
        return Err(xpkg::XpkgError::new_categorized("E_RECOVERY_SNAPSHOT_INVALID", "recovery", "操作结果档案与成功指针不一致".to_string()).into());
    }
    Ok(result)
}

fn print_action_result(pointer: &Path) -> Result<()> {
    print_json(&action_result(pointer)?);
    Ok(())
}

fn print_install_result(db: &state::StateDb) -> Result<()> {
    print_json(&transaction::latest_result(db)?);
    Ok(())
}

fn verify_subject_is_plan(input: &Path) -> Result<bool> {
    let metadata = std::fs::symlink_metadata(input).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            return xpkg::XpkgError::trust_gate(format!(
                "无法检查验证输入 {}: {}",
                input.display(),
                e
            ));
        }
        xpkg::XpkgError::io_categorized(
            "E_TRUSTGATE_FAILED",
            "trust",
            &e,
            format!("无法检查验证输入 {}: {}", input.display(), e),
        )
    })?;
    if metadata.file_type().is_symlink() {
        return Err(xpkg::XpkgError::new_categorized(
            "E_PATH_INVALID",
            "path",
            format!("验证输入不能是符号链接: {}", input.display()),
        )
        .into());
    }
    if metadata.is_dir() {
        return Ok(false);
    }
    let mut file = crate::json_io::open_strict_regular(input, "E_TRUSTGATE_FAILED", "trust")?;
    let mut prefix = [0u8; 512];
    let count = std::io::Read::read(&mut file, &mut prefix)
        .map_err(|e| xpkg::XpkgError::from_io_error("E_TRUSTGATE_FAILED", "trust", &e))?;
    let sample = &prefix[..count];
    if sample.starts_with(b"PK") {
        return Ok(false);
    }
    let trimmed = sample.iter().position(|byte| !byte.is_ascii_whitespace()).unwrap_or(count);
    if trimmed >= count || !matches!(sample[trimmed], b'{' | b'[') {
        // 非 ZIP 且非 JSON 对象/数组：沿用原 TrustGate 对未知介质输入的报错路径。
        return Ok(false);
    }
    let value = crate::json_io::read_strict_json_for(input, "E_PLAN_INVALID", "plan")?;
    Ok(value["type"] == "plan"
        || (value.get("plan_id").is_some() && value.get("command").is_some()))
}

fn print_plan_or_human(plan: &Value, json_output: bool, title: &str) -> Result<()> {
    if json_output {
        print_json(plan);
    } else {
        crate::info!("{}", title);
        crate::info!("{}", serde_json::to_string_pretty(plan)?);
    }
    Ok(())
}

fn print_plan_entries(plan: &[install::PlanEntry]) {
    crate::info!("执行计划(dry-run,未改动):");
    for (name, version, strategy, action, old_prefix, new_prefix) in plan {
        crate::info!("  {} {} as={}  {}", name, version, strategy, action);
        crate::info!("    prefix: {} -> {}", old_prefix, new_prefix);
    }
}

fn main() {
    let raw_json = std::env::args().any(|argument| argument == "--json");
    log::set_machine(raw_json);
    if let Err(error) = run() {
        log::debug_error(&error.message);
        if raw_json {
            eprintln!(
                "{}",
                serde_json::to_string_pretty(&error.to_value()).unwrap()
            );
        } else {
            eprintln!("error[{}]: {}", error.code, error.message);
        }
        std::process::exit(error.exit_code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn result_archive() -> (tempfile::TempDir, PathBuf, Value, Value) {
        let directory = tempfile::tempdir().unwrap();
        let operation_dir = directory.path().join("operations/1-1");
        std::fs::create_dir_all(&operation_dir).unwrap();
        let operation_path = operation_dir.join("operation.json");
        let output = json!({"artifact": "value"});
        let record = json!({
            "spec": xpkg::SPEC_VERSION,
            "type": "test-operation",
            "operate_id": "1-1",
            "status": "succeeded",
            "stage": "finished",
            "input": {},
            "output": output,
            "error": Value::Null,
        });
        let result = action::operation_result(
            &record,
            "success",
            "finished",
            record["output"].clone(),
            Value::Null,
            "not_needed",
        );
        let pointer = json!({
            "operate_id": "1-1",
            "operation": operation_path,
            "record": record,
            "status": "succeeded",
            "output": output,
        });
        action::write_json_atomic(&operation_path, &pointer["record"]).unwrap();
        action::write_json_atomic(&operation_dir.join("result.json"), &result).unwrap();
        let pointer_path = directory.path().join("successful.json");
        action::write_json_atomic(&pointer_path, &pointer).unwrap();
        (directory, pointer_path, record, result)
    }

    #[test]
    fn action_result_requires_complete_matching_archive() {
        let (_directory, pointer_path, record, result) = result_archive();
        let result_path = PathBuf::from(
            action::pointer(&pointer_path).unwrap()["operation"]
                .as_str()
                .unwrap(),
        )
        .parent()
        .unwrap()
        .join("result.json");
        let operation_path = result_path.with_file_name("operation.json");
        let pointer_before = std::fs::read(&pointer_path).unwrap();
        assert_eq!(action_result(&pointer_path).unwrap(), result);

        std::fs::remove_file(&result_path).unwrap();
        assert!(action_result(&pointer_path)
            .unwrap_err()
            .message
            .contains("操作结果档案缺失"));
        action::write_json_atomic(&result_path, &result).unwrap();

        std::fs::write(&result_path, "{").unwrap();
        assert!(action_result(&pointer_path).is_err());
        action::write_json_atomic(&result_path, &result).unwrap();

        for (field, value) in [
            ("operate_id", json!("other")),
            ("status", json!("failed")),
            ("outputs", json!({"artifact": "other"})),
        ] {
            let mut damaged = result.clone();
            damaged[field] = value;
            action::write_json_atomic(&result_path, &damaged).unwrap();
            assert!(action_result(&pointer_path)
                .unwrap_err()
                .message
                .contains("操作结果档案与成功指针不一致"));
            action::write_json_atomic(&result_path, &result).unwrap();
        }

        let mut damaged_operation = record;
        damaged_operation["operate_id"] = json!("other");
        action::write_json_atomic(&operation_path, &damaged_operation).unwrap();
        assert!(action_result(&pointer_path)
            .unwrap_err()
            .message
            .contains("成功指针与磁盘 operation 记录不一致"));
        assert_eq!(std::fs::read(&pointer_path).unwrap(), pointer_before);
    }

    #[test]
    fn permission_error_field_depends_on_command_context() {
        let workspace = tempfile::tempdir().unwrap();
        let project = workspace.path().join("proj");
        std::fs::create_dir_all(project.join("payload/bin")).unwrap();
        std::fs::write(
            project.join("xpkg.json"),
            json!({
                "spec": "xpn/4", "name": "perm-probe", "version": "0.1.0",
                "codename": "dev", "type": "xpkg", "pkg_type": "resource",
            })
            .to_string(),
        )
        .unwrap();
        std::fs::write(project.join("payload/bin/tool"), "x").unwrap();
        let project_text = project.to_string_lossy().to_string();
        let out_text = workspace.path().join("out").to_string_lossy().to_string();
        let pack_matches = command::cli()
            .try_get_matches_from([
                "xpn", "pack", "--in", project_text.as_str(), "--out", out_text.as_str(),
            ])
            .unwrap();
        let pack_invocation = command::invocation(&pack_matches).unwrap();
        let pack_config = command::from_matches(
            &pack_invocation.name,
            &pack_invocation.matches,
            Path::new("/"),
        )
        .unwrap();
        let error = AppError {
            code: "E_PERMISSION_DENIED".to_string(),
            category: "permission".to_string(),
            message: format!(
                "读取 {}/payload/bin/tool: Permission denied (os error 13)",
                project_text
            ),
            exit_code: 1,
            field: None,
            detail: None,
            command: None,
            retryable: false,
        };
        let mapped = permission_context(error, "pack", &pack_config);
        assert_eq!(mapped.field.as_deref(), Some("in"));

        let root = workspace.path().join("root");
        let root_text = root.to_string_lossy().to_string();
        let list_matches = command::cli()
            .try_get_matches_from(["xpn", "list", "--install_root", root_text.as_str()])
            .unwrap();
        let list_invocation = command::invocation(&list_matches).unwrap();
        let list_config = command::from_matches(
            &list_invocation.name,
            &list_invocation.matches,
            Path::new("/"),
        )
        .unwrap();
        let error = AppError {
            code: "E_PERMISSION_DENIED".to_string(),
            category: "permission".to_string(),
            message: "Permission denied (os error 13)".to_string(),
            exit_code: 1,
            field: None,
            detail: None,
            command: None,
            retryable: false,
        };
        let mapped = permission_context(error, "list", &list_config);
        assert_eq!(mapped.field.as_deref(), Some("install_root"));
    }

    #[test]
    fn operation_identity_tracks_media_content_and_strategy() {
        let directory = tempfile::tempdir().unwrap();
        let media = directory.path().join("media.xpse");
        std::fs::write(&media, b"first-content").unwrap();
        let first = media_operation_identity(&media);
        std::fs::write(&media, b"changed-content").unwrap();
        let second = media_operation_identity(&media);
        assert!(!first.is_empty());
        assert!(!second.is_empty());
        assert_ne!(first, second);

        let directory = directory.path().join("media-dir");
        std::fs::create_dir_all(&directory).unwrap();
        assert_eq!(media_operation_identity(&directory), "");
        std::fs::write(directory.join("contract.json"), b"{\"v\":1}").unwrap();
        let first_dir = media_operation_identity(&directory);
        std::fs::write(directory.join("xp_index.json"), b"{\"index\":1}").unwrap();
        let second_dir = media_operation_identity(&directory);
        assert!(!first_dir.is_empty());
        assert!(!second_dir.is_empty());
        assert_ne!(first_dir, second_dir);

        let empty = BTreeMap::new();
        let mut overrides = BTreeMap::new();
        overrides.insert("package:app#default".to_string(), "deb".to_string());
        assert_ne!(
            install_strategy_identity(&Some("tar".to_string()), &empty),
            install_strategy_identity(&Some("deb".to_string()), &empty)
        );
        assert_ne!(
            install_strategy_identity(&None, &empty),
            install_strategy_identity(&None, &overrides)
        );
    }
}
