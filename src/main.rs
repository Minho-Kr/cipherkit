use cipherkit::search::{decode_chain, encode_chain, SearchResult};
use cipherkit::{all_codecs, find_codec, plausibility, preview, search, Codec, Kind, SearchOptions};
use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};
use std::io::{IsTerminal, Read, Write};
use std::path::PathBuf;
use std::process::ExitCode;

/// Paste any mystery string, get it decoded automatically.
#[derive(Parser)]
#[command(name = "cipherkit", version, args_conflicts_with_subcommands = true)]
struct Cli {
    #[command(subcommand)]
    cmd: Option<Cmd>,
    #[command(flatten)]
    decode: DecodeArgs,
}

#[derive(Subcommand)]
enum Cmd {
    /// Auto-detect and decode (the default when no subcommand is given)
    Decode(DecodeArgs),
    /// Build an encoding chain, e.g. `encode --chain base64,hex "hi"`
    Encode(EncodeArgs),
    /// List every codec cipherkit knows
    List,
    /// Show the plausibility score breakdown for a string
    Score(InputArgs),
}

#[derive(Args, Clone)]
struct InputArgs {
    /// Input string (omit or use '-' to read stdin)
    input: Option<String>,
    /// Read input from a file instead
    #[arg(short, long)]
    file: Option<PathBuf>,
}

#[derive(Args, Clone)]
struct DecodeArgs {
    #[command(flatten)]
    src: InputArgs,
    /// Show why each step was chosen and the top alternatives
    #[arg(long)]
    explain: bool,
    /// Machine-readable JSON output
    #[arg(long)]
    json: bool,
    /// Print only the decoded output (for scripts)
    #[arg(short, long)]
    quiet: bool,
    /// Maximum number of decoding layers to search
    #[arg(long, default_value_t = 5)]
    depth: usize,
    /// How many alternative candidates to list
    #[arg(long, default_value_t = 2)]
    top: usize,
    /// Skip the search and apply these decoders in order (comma separated)
    #[arg(long, value_delimiter = ',')]
    chain: Vec<String>,
    /// Cap on explored candidates
    #[arg(long, default_value_t = 30_000)]
    max_nodes: usize,
}

#[derive(Args)]
struct EncodeArgs {
    #[command(flatten)]
    src: InputArgs,
    /// Encoders to apply in order (comma separated), e.g. base64,rot13,hex
    #[arg(long, value_delimiter = ',', required = true)]
    chain: Vec<String>,
    /// Machine-readable JSON output
    #[arg(long)]
    json: bool,
}

fn read_input(src: &InputArgs) -> Result<Vec<u8>, String> {
    if let Some(path) = &src.file {
        return std::fs::read(path).map_err(|e| format!("cannot read {}: {}", path.display(), e));
    }
    match src.input.as_deref() {
        Some(s) if s != "-" => Ok(s.as_bytes().to_vec()),
        _ => {
            if std::io::stdin().is_terminal() {
                return Err("no input: pass a string, --file PATH, or pipe data on stdin".into());
            }
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf).map_err(|e| e.to_string())?;
            Ok(buf)
        }
    }
}

fn parse_chain(names: &[String]) -> Result<Vec<Codec>, String> {
    names
        .iter()
        .filter(|n| !n.trim().is_empty())
        .map(|n| find_codec(n).ok_or_else(|| format!("unknown codec '{}' (see `cipherkit list`)", n)))
        .collect()
}

fn output_json(data: &[u8]) -> Value {
    match std::str::from_utf8(data) {
        Ok(s) => json!({ "output": s, "is_text": true }),
        Err(_) => json!({
            "output": String::from_utf8_lossy(data),
            "is_text": false,
            "output_hex": data.iter().map(|b| format!("{:02x}", b)).collect::<String>(),
        }),
    }
}

fn candidate_json(r: &SearchResult, idx: usize) -> Value {
    let n = &r.nodes[idx];
    let mut v = output_json(&n.data);
    v["chain"] = json!(r.chain_names(idx));
    v["label"] = json!(r.chain_label(idx));
    v["plausibility"] = json!((n.score * 1000.0).round() / 1000.0);
    v["rank"] = json!((n.rank.max(0.0) * 1000.0).round() / 1000.0);
    v
}

fn print_text_output(data: &[u8]) {
    let text = match std::str::from_utf8(data) {
        Ok(s) => s.to_string(),
        Err(_) => preview(data, 0),
    };
    // ignore a closed pipe (e.g. `| head`) instead of panicking
    let _ = writeln!(std::io::stdout(), "{}", text);
}

fn explain_steps(r: &SearchResult, best: usize) -> Vec<Value> {
    let mut steps = vec![];
    for &i in &r.path(best) {
        let n = &r.nodes[i];
        let parent = &r.nodes[n.parent.unwrap()];
        let codec = &r.codecs[n.codec.unwrap()];
        let alts: Vec<Value> = r
            .children(n.parent.unwrap())
            .into_iter()
            .filter(|&c| c != i)
            .take(3)
            .map(|c| {
                json!({
                    "codec": r.codecs[r.nodes[c].codec.unwrap()].name,
                    "best_reachable": (r.nodes[c].best_below.max(0.0) * 1000.0).round() / 1000.0,
                    "preview": preview(&r.nodes[c].data, 40),
                })
            })
            .collect();
        steps.push(json!({
            "codec": codec.name,
            "why": codec.describe(),
            "input_len": parent.data.len(),
            "output_len": n.data.len(),
            "score_before": (parent.score * 1000.0).round() / 1000.0,
            "score_after": (n.score * 1000.0).round() / 1000.0,
            "best_reachable": (n.best_below.max(0.0) * 1000.0).round() / 1000.0,
            "alternatives": alts,
        }));
    }
    steps
}

fn run_decode(a: &DecodeArgs) -> Result<(), String> {
    let raw = read_input(&a.src)?;
    let input = trim_ascii(&raw);
    if input.is_empty() {
        return Err("input is empty".into());
    }
    if !a.chain.is_empty() {
        let chain = parse_chain(&a.chain)?;
        let out = decode_chain(input, &chain)?;
        if a.json {
            let mut v = output_json(&out);
            v["chain"] = json!(chain.iter().map(|c| c.name.clone()).collect::<Vec<_>>());
            v["score"] = json!(plausibility(&out).total);
            println!("{}", serde_json::to_string_pretty(&v).unwrap());
        } else {
            print_text_output(&out);
        }
        return Ok(());
    }

    let opts = SearchOptions { max_depth: a.depth, max_nodes: a.max_nodes.max(10), ..Default::default() };
    let r = search(input, &opts);
    let best = r.ranked[0];
    let top = if a.explain { a.top.max(3) } else { a.top };
    let alts: Vec<usize> = r.ranked.iter().skip(1).take(top).copied().collect();

    if a.json {
        let mut v = json!({
            "best": candidate_json(&r, best),
            "alternatives": alts.iter().map(|&i| candidate_json(&r, i)).collect::<Vec<_>>(),
            "explored": r.nodes.len(),
            "truncated": r.truncated,
        });
        if a.explain {
            v["steps"] = json!(explain_steps(&r, best));
        }
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
        return Ok(());
    }
    let n = &r.nodes[best];
    if a.quiet {
        print_text_output(&n.data);
        return Ok(());
    }
    if n.parent.is_none() {
        println!("No decoding beats the input itself (score {:.2}) — it already looks like plain text or an unknown format.", n.score);
    } else {
        let conf = if n.score >= 0.6 { "" } else if n.score >= 0.35 { "  [medium confidence]" } else { "  [low confidence]" };
        println!("Best: {}  (plausibility {:.2}){}", r.chain_label(best), n.score, conf);
        println!("----");
        print_text_output(&n.data);
        println!("----");
    }
    if a.explain && n.parent.is_some() {
        println!("\nWhy this chain:");
        for (k, s) in explain_steps(&r, best).iter().enumerate() {
            println!(
                "  {}. {}: {}\n     {} -> {} bytes, plausibility {} -> {}, best final result through this step {}",
                k + 1,
                s["codec"].as_str().unwrap(),
                s["why"].as_str().unwrap(),
                s["input_len"],
                s["output_len"],
                s["score_before"],
                s["score_after"],
                s["best_reachable"]
            );
            let list = s["alternatives"].as_array().unwrap();
            if list.is_empty() {
                println!("     no other decoder applied at this step");
            }
            for alt in list {
                println!(
                    "     instead: {:<16} best reachable {:<6} {}",
                    alt["codec"].as_str().unwrap(),
                    alt["best_reachable"],
                    alt["preview"].as_str().unwrap()
                );
            }
        }
    }
    if !alts.is_empty() {
        println!("\n{} (rank = plausibility minus chain penalties)", if a.explain { "Top alternatives overall" } else { "Also possible" });
        for (k, &i) in alts.iter().enumerate() {
            println!("  {}. {:.2}  {:<34} {}", k + 2, r.nodes[i].rank.max(0.0), r.chain_label(i), preview(&r.nodes[i].data, 50));
        }
    }
    if a.explain {
        println!("\nExplored {} candidates{}.", r.nodes.len(), if r.truncated { " (node cap reached)" } else { "" });
    }
    Ok(())
}

fn run_encode(a: &EncodeArgs) -> Result<(), String> {
    let mut input = read_input(&a.src)?;
    if a.src.input.is_none() || a.src.file.is_some() {
        while input.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            input.pop();
        }
    }
    let chain = parse_chain(&a.chain)?;
    let out = encode_chain(&input, &chain)?;
    if a.json {
        let mut v = output_json(&out);
        v["chain"] = json!(chain.iter().map(|c| c.name.clone()).collect::<Vec<_>>());
        let undo: Vec<String> = chain.iter().rev().map(|c| c.name.clone()).collect();
        v["decode_with"] = json!(undo);
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    } else {
        print_text_output(&out);
    }
    Ok(())
}

fn run_list() {
    let codecs = all_codecs();
    println!("{:<18} {:<10} detects", "codec", "kind");
    for c in codecs.iter().filter(|c| !c.name.starts_with("caesar-") || c.name == "caesar-1") {
        let kind = match c.kind {
            Kind::Encoding => "encoding",
            Kind::Transform => "cipher",
            Kind::Terminal => "view-only",
        };
        let name = if c.name == "caesar-1" { "caesar-1..25".to_string() } else { c.name.clone() };
        println!("{:<18} {:<10} {}", name, kind, c.describe());
    }
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let s = b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len());
    let e = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(s, |p| p + 1);
    &b[s..e]
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match &cli.cmd {
        Some(Cmd::Decode(a)) => run_decode(a),
        Some(Cmd::Encode(a)) => run_encode(a),
        Some(Cmd::Score(src)) => read_input(src).map(|raw| {
            let p = plausibility(trim_ascii(&raw));
            println!(
                "plausibility {:.3}  (utf8 {}, printable {:.2}, english {:.2}, hangul {:.2}, language {:.2}, structured {:.2})",
                p.total, p.utf8, p.printable, p.english, p.hangul_ratio, p.language, p.structured
            );
        }),
        Some(Cmd::List) => {
            run_list();
            Ok(())
        }
        None => run_decode(&cli.decode),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cipherkit: {}", e);
            ExitCode::FAILURE
        }
    }
}
