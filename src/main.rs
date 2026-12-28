use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;

use cedar_policy::{Authorizer, Decision, PolicySet, Schema};
use cedar_policy_symcc::solver::LocalSolver;
use cedar_policy_symcc::{CedarSymCompiler, CompiledPolicySet, CompiledSchema};
use clap::{Parser, Subcommand};
use serde::Deserialize;
use serde_json::json;

#[derive(Parser)]
#[command(
    name = "never-allow",
    version,
    about = "Verify Cedar policies against never-allow rules with CVC5 counterexamples"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Check never-allow rules in never-allow.yml
    Check {
        #[arg(long, default_value = "never-allow.yml")]
        config: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Also write a SARIF 2.1.0 report to this path
        #[arg(long)]
        sarif: Option<PathBuf>,
    },
    /// Check that CVC5 1.3.1 is available
    Doctor,
    /// Print the Cedar policy generated for each never-allow rule
    Explain {
        #[arg(long, default_value = "never-allow.yml")]
        config: PathBuf,
    },
    /// Write a small example schema, policy set, and never-allow.yml
    Init {
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Sarif,
}

#[derive(Debug, Deserialize)]
struct Config {
    #[serde(default)]
    version: Option<u32>,
    schema: String,
    #[serde(deserialize_with = "deserialize_policy_refs")]
    policies: Vec<String>,
    never_allow: Vec<Rule>,
}

fn deserialize_policy_refs<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    match OneOrMany::deserialize(deserializer)? {
        OneOrMany::One(s) => Ok(vec![s]),
        OneOrMany::Many(v) => Ok(v),
    }
}

#[derive(Debug, Deserialize)]
struct Rule {
    id: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    principal: Option<PrincipalSpec>,
    #[serde(default)]
    action: Option<ActionSpec>,
    #[serde(default)]
    resource: Option<ResourceSpec>,
    #[serde(default)]
    when: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PrincipalSpec {
    #[serde(rename = "type")]
    ty: Option<String>,
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ActionSpec {
    id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ResourceSpec {
    #[serde(rename = "type")]
    ty: Option<String>,
    id: Option<String>,
    #[serde(default)]
    attrs: Option<BTreeMap<String, serde_yaml::Value>>,
}

fn yaml_to_cedar(value: &serde_yaml::Value) -> Result<String, String> {
    match value {
        serde_yaml::Value::String(s) => Ok(serde_json::to_string(s).unwrap()),
        serde_yaml::Value::Bool(b) => Ok(b.to_string()),
        serde_yaml::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(i.to_string())
            } else if let Some(f) = n.as_f64() {
                Ok(f.to_string())
            } else {
                Err("unsupported number in attrs".into())
            }
        }
        serde_yaml::Value::Sequence(items) => {
            let parts: Result<Vec<_>, _> = items.iter().map(yaml_to_cedar).collect();
            Ok(format!("[{}]", parts?.join(", ")))
        }
        _ => Err("attrs values must be strings, booleans, numbers, or lists".into()),
    }
}

fn compile_rule(rule: &Rule) -> Result<String, String> {
    if rule.id.trim().is_empty() {
        return Err("rule id must not be empty".into());
    }
    let principal = match &rule.principal {
        None => "principal".to_string(),
        Some(p) => match (&p.ty, &p.id) {
            (Some(ty), Some(id)) => {
                format!("principal == {ty}::{}", serde_json::to_string(id).unwrap())
            }
            (Some(ty), None) => format!("principal is {ty}"),
            (None, Some(_)) => {
                return Err(format!(
                    "rule {}: principal.id requires principal.type",
                    rule.id
                ))
            }
            (None, None) => "principal".to_string(),
        },
    };
    let action = match &rule.action {
        Some(a) if a.id.is_some() => format!(
            "action == Action::{}",
            serde_json::to_string(a.id.as_ref().unwrap()).unwrap()
        ),
        _ => "action".to_string(),
    };
    let (resource, mut conditions) = match &rule.resource {
        None => ("resource".to_string(), Vec::new()),
        Some(r) => {
            let base = match (&r.ty, &r.id) {
                (Some(ty), Some(id)) => {
                    format!("resource == {ty}::{}", serde_json::to_string(id).unwrap())
                }
                (Some(ty), None) => format!("resource is {ty}"),
                (None, Some(_)) => {
                    return Err(format!(
                        "rule {}: resource.id requires resource.type",
                        rule.id
                    ))
                }
                (None, None) => "resource".to_string(),
            };
            let mut conds = Vec::new();
            if let Some(attrs) = &r.attrs {
                for (key, value) in attrs {
                    conds.push(format!("resource.{key} == {}", yaml_to_cedar(value)?));
                }
            }
            (base, conds)
        }
    };
    if let Some(when) = &rule.when {
        if !when.trim().is_empty() {
            conditions.push(format!("({when})"));
        }
    }
    let condition = if conditions.is_empty() {
        String::new()
    } else {
        format!("\nwhen {{ {} }}", conditions.join(" && "))
    };
    Ok(format!(
        "// never-allow rule: {}\npermit(\n  {principal},\n  {action},\n  {resource}\n){condition};\n",
        rule.id
    ))
}

fn read_text(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("could not read {}: {e}", path.display()))
}

fn resolve_path(config_path: &Path, value: &str) -> PathBuf {
    let path = Path::new(value);
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(path)
    }
}

#[derive(Debug)]
struct RuleResult {
    id: String,
    description: Option<String>,
    status: String,
    request_env: Option<String>,
    counterexample: Option<String>,
    error: Option<String>,
}

async fn check(config_path: &Path) -> Result<Vec<RuleResult>, String> {
    let text = read_text(config_path)?;
    let config: Config = serde_yaml::from_str(&text).map_err(|e| format!("invalid YAML: {e}"))?;
    if let Some(v) = config.version {
        if v != 1 {
            return Err(format!("unsupported version {v}; expected 1"));
        }
    }
    if config.never_allow.is_empty() {
        return Err("never_allow must contain at least one rule".into());
    }
    let schema_path = resolve_path(config_path, &config.schema);
    let schema_text = read_text(&schema_path)?;
    let (schema, _warnings) = Schema::from_cedarschema_str(&schema_text)
        .map_err(|e| format!("invalid Cedar schema {}: {e}", schema_path.display()))?;
    let compiled_schema =
        CompiledSchema::new(&schema).map_err(|e| format!("schema compile failed: {e}"))?;

    let mut policy_set = PolicySet::new();
    for policy_ref in &config.policies {
        let path = resolve_path(config_path, policy_ref);
        let policy_text = read_text(&path)?;
        let parsed = PolicySet::from_str(&policy_text)
            .map_err(|e| format!("invalid Cedar policies {}: {e}", path.display()))?;
        for p in parsed.policies() {
            policy_set
                .add(p.clone())
                .map_err(|e| format!("policy id collision: {e}"))?;
        }
    }

    let mut compiler = CedarSymCompiler::new(LocalSolver::cvc5().map_err(|e| {
        format!("could not start cvc5 (set CVC5 to a cvc5 1.3.1 binary or put it on PATH): {e}")
    })?)
    .map_err(|e| format!("symcc init failed: {e}"))?;

    let mut results = Vec::new();
    let request_envs: Vec<_> = schema.request_envs().collect();
    for rule in &config.never_allow {
        let policy_text = match compile_rule(rule) {
            Ok(p) => p,
            Err(e) => {
                results.push(RuleResult {
                    id: rule.id.clone(),
                    description: rule.description.clone(),
                    status: "error".into(),
                    request_env: None,
                    counterexample: None,
                    error: Some(e),
                });
                continue;
            }
        };
        let bad_set = match PolicySet::from_str(&policy_text) {
            Ok(p) => p,
            Err(e) => {
                results.push(RuleResult {
                    id: rule.id.clone(),
                    description: rule.description.clone(),
                    status: "error".into(),
                    request_env: None,
                    counterexample: None,
                    error: Some(format!("generated Cedar policy failed to parse: {e}")),
                });
                continue;
            }
        };

        let mut violation: Option<(String, String)> = None;
        let mut rule_error: Option<String> = None;
        for req_env in &request_envs {
            let compiled_app =
                match CompiledPolicySet::compile(&policy_set, req_env, &compiled_schema) {
                    Ok(c) => c,
                    Err(e) => {
                        rule_error = Some(format!("policy compile failed: {e}"));
                        break;
                    }
                };
            let compiled_bad = match CompiledPolicySet::compile(&bad_set, req_env, &compiled_schema)
            {
                Ok(c) => c,
                Err(e) => {
                    rule_error = Some(format!("never-allow compile failed: {e}"));
                    break;
                }
            };
            let cex = compiler
                .check_disjoint_with_counterexample_opt(&compiled_app, &compiled_bad)
                .await
                .map_err(|e| format!("cvc5 query failed: {e}"))?;
            if let Some(env) = cex {
                let allowed =
                    Authorizer::new().is_authorized(&env.request, &policy_set, &env.entities);
                let status_note = if allowed.decision() == Decision::Allow {
                    "allowed"
                } else {
                    "unexpected-deny"
                };
                violation = Some((
                    String::new(),
                    format!(
                        "{status_note}\n{}",
                        format!("{env}").replace("::\"\"", "::\"<any>\"")
                    ),
                ));
                break;
            }
        }
        results.push(RuleResult {
            id: rule.id.clone(),
            description: rule.description.clone(),
            status: if rule_error.is_some() {
                "error".into()
            } else if violation.is_some() {
                "fail".into()
            } else {
                "pass".into()
            },
            request_env: None,
            counterexample: violation.map(|(_, cex)| cex),
            error: rule_error,
        });
    }
    Ok(results)
}

fn format_sarif(results: &[RuleResult], config_path: &Path) -> String {
    let rules: Vec<_> = results
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.id,
                "shortDescription": { "text": r.description.clone().unwrap_or_else(|| r.id.clone()) },
            })
        })
        .collect();
    let findings: Vec<_> = results
        .iter()
        .filter(|r| r.status != "pass")
        .map(|r| {
            let mut text = match r.status.as_str() {
                "fail" => format!("Never-allow rule violated: {}", r.id),
                _ => format!("Never-allow check error: {}", r.id),
            };
            if let Some(desc) = &r.description {
                text.push_str(&format!(" — {desc}"));
            }
            if let Some(cex) = &r.counterexample {
                text.push_str(&format!("\n{cex}"));
            }
            if let Some(err) = &r.error {
                text.push_str(&format!("\n{err}"));
            }
            json!({
                "ruleId": r.id,
                "level": if r.status == "fail" { "error" } else { "warning" },
                "message": { "text": text },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": config_path.to_string_lossy() }
                    }
                }]
            })
        })
        .collect();
    serde_json::to_string_pretty(&json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "never-allow",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://github.com/zz-plant/cedar-never-allow",
                    "rules": rules
                }
            },
            "results": findings
        }]
    }))
    .unwrap()
}

fn doctor() -> Result<(), String> {
    let cvc5 = std::env::var("CVC5").unwrap_or_else(|_| "cvc5".into());
    let output = Command::new(&cvc5).arg("--version").output().map_err(|e| {
        format!("could not run cvc5 ({cvc5}): {e}. Install cvc5 1.3.1 or set CVC5.")
    })?;
    if !output.status.success() {
        return Err(format!("cvc5 --version exited with {}", output.status));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let first = text.lines().next().unwrap_or("").trim().to_string();
    if !text.contains("1.3.1") {
        return Err(format!(
            "cvc5 1.3.1 is required by cedar-policy-symcc 0.10; found: {first}"
        ));
    }
    println!("ok   cvc5 1.3.1 ({cvc5})");
    Ok(())
}

fn explain(config_path: &Path) -> Result<Vec<String>, String> {
    let text = read_text(config_path)?;
    let config: Config = serde_yaml::from_str(&text).map_err(|e| format!("invalid YAML: {e}"))?;
    let mut out = Vec::new();
    for rule in &config.never_allow {
        out.push(format!("# rule: {}", rule.id));
        out.push(compile_rule(rule)?);
    }
    Ok(out)
}

fn write_example(dir: &Path, force: bool) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("could not create {}: {e}", dir.display()))?;
    let files: [(&str, &str); 3] = [
        (
            "schema.cedarschema",
            "entity Role;\nentity Patient {\n  sensitivity: String,\n  ward: String,\n};\naction \"read\" appliesTo {\n  principal: [Role],\n  resource: [Patient],\n};\n",
        ),
        (
            "policies.cedar",
            "// Broad read permit: the never-allow rule below should catch a counterexample.\npermit(\n  principal is Role,\n  action == Action::\"read\",\n  resource is Patient\n);\n",
        ),
        (
            "never-allow.yml",
            "version: 1\nschema: schema.cedarschema\npolicies:\n  - policies.cedar\nnever_allow:\n  - id: no-nurse-high-sensitivity\n    description: Nurses must never read high-sensitivity patient records\n    principal:\n      type: Role\n      id: nurse\n    action:\n      id: read\n    resource:\n      type: Patient\n      attrs:\n        sensitivity: high\n  - id: no-ward-escape\n    description: No role may read records from the restricted ward\n    resource:\n      type: Patient\n      attrs:\n        ward: restricted\n",
        ),
    ];
    for (name, content) in files {
        let path = dir.join(name);
        if path.exists() && !force {
            return Err(format!(
                "{} already exists (pass --force to overwrite)",
                path.display()
            ));
        }
        std::fs::write(&path, content)
            .map_err(|e| format!("could not write {}: {e}", path.display()))?;
    }
    println!(
        "Wrote schema.cedarschema, policies.cedar, and never-allow.yml in {}",
        dir.display()
    );
    Ok(())
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match cli.command {
        Commands::Doctor => {
            if let Err(e) = doctor() {
                eprintln!("error: {e}");
                std::process::exit(2);
            }
        }
        Commands::Explain { config } => match explain(&config) {
            Ok(lines) => {
                for line in lines {
                    println!("{line}");
                }
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(2);
            }
        },
        Commands::Init { dir, force } => {
            if let Err(e) = write_example(&dir, force) {
                eprintln!("error: {e}");
                std::process::exit(2);
            }
        }
        Commands::Check {
            config,
            format,
            sarif,
        } => match check(&config).await {
            Ok(results) => {
                let failed = results.iter().filter(|r| r.status == "fail").count();
                let errored = results.iter().filter(|r| r.status == "error").count();
                if let Some(path) = &sarif {
                    if let Err(e) = std::fs::write(path, format_sarif(&results, &config)) {
                        eprintln!("error: could not write {}: {e}", path.display());
                        std::process::exit(2);
                    }
                }
                match format {
                    OutputFormat::Json => {
                        let payload = json!({
                            "ok": failed == 0 && errored == 0,
                            "violations": failed,
                            "errors": errored,
                            "rules": results.iter().map(|r| json!({
                                "id": r.id,
                                "description": r.description,
                                "status": r.status,
                                "request_env": r.request_env,
                                "counterexample": r.counterexample,
                                "error": r.error,
                            })).collect::<Vec<_>>(),
                        });
                        println!("{}", serde_json::to_string_pretty(&payload).unwrap());
                    }
                    OutputFormat::Text => {
                        for r in &results {
                            match r.status.as_str() {
                                "pass" => println!("PASS  {}", r.id),
                                "fail" => {
                                    println!("FAIL  {}", r.id);
                                    if let Some(desc) = &r.description {
                                        println!("      {desc}");
                                    }
                                    if let Some(cex) = &r.counterexample {
                                        for line in cex.lines() {
                                            println!("      {line}");
                                        }
                                    }
                                }
                                _ => {
                                    println!("ERROR {}", r.id);
                                    if let Some(err) = &r.error {
                                        println!("      {err}");
                                    }
                                }
                            }
                        }
                        println!(
                            "\n{} rule(s): {} passed, {} violated, {} error(s)",
                            results.len(),
                            results.len() - failed - errored,
                            failed,
                            errored
                        );
                    }
                    OutputFormat::Sarif => {
                        println!("{}", format_sarif(&results, &config));
                    }
                }
                std::process::exit(if failed == 0 && errored == 0 { 0 } else { 1 });
            }
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(2);
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiles_structured_rule_to_cedar() {
        let rule: Rule = serde_yaml::from_str(
            "id: no-nurse-high\nprincipal:\n  type: Role\n  id: nurse\naction:\n  id: read\nresource:\n  type: Patient\n  attrs:\n    sensitivity: high\n",
        )
        .unwrap();
        let cedar = compile_rule(&rule).unwrap();
        assert!(cedar.contains("principal == Role::\"nurse\""));
        assert!(cedar.contains("action == Action::\"read\""));
        assert!(cedar.contains("resource is Patient"));
        assert!(cedar.contains("resource.sensitivity == \"high\""));
    }

    #[test]
    fn compiles_wildcard_rule_with_when() {
        let rule: Rule =
            serde_yaml::from_str("id: no-ward\nwhen: resource.ward == \"restricted\"\n").unwrap();
        let cedar = compile_rule(&rule).unwrap();
        assert!(cedar.contains("principal,"));
        assert!(cedar.contains("action,"));
        assert!(cedar.contains("resource\n"));
        assert!(cedar.contains("when { (resource.ward == \"restricted\") }"));
    }

    #[test]
    fn rejects_id_without_type() {
        let rule: Rule = serde_yaml::from_str("id: bad\nprincipal:\n  id: nurse\n").unwrap();
        assert!(compile_rule(&rule)
            .unwrap_err()
            .contains("principal.id requires principal.type"));
    }
}
