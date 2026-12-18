//! Breadth-first search over decoder chains, ranked by plausibility.

use crate::codecs::{all_codecs, Codec, Kind};
use crate::score::plausibility;
use std::collections::{HashSet, VecDeque};

#[derive(Clone, Debug)]
pub struct SearchOptions {
    /// Maximum number of decoding steps in a chain.
    pub max_depth: usize,
    /// Hard cap on explored nodes (keeps huge inputs fast).
    pub max_nodes: usize,
    /// Penalty subtracted per step so shorter chains win ties.
    pub depth_penalty: f64,
}

impl Default for SearchOptions {
    fn default() -> Self {
        SearchOptions { max_depth: 5, max_nodes: 30_000, depth_penalty: 0.02 }
    }
}

#[derive(Clone, Debug)]
pub struct Node {
    pub data: Vec<u8>,
    pub parent: Option<usize>,
    /// index into `SearchResult::codecs` of the step that produced this node
    pub codec: Option<usize>,
    pub depth: usize,
    /// plausibility of `data` being the final plaintext
    pub score: f64,
    /// accumulated chain penalty (per step, extra for unconvincing cipher steps)
    pub penalty: f64,
    /// ranking value: score minus penalty
    pub rank: f64,
    /// best `rank` anywhere in this node's subtree (including itself)
    pub best_below: f64,
}

pub struct SearchResult {
    pub codecs: Vec<Codec>,
    pub nodes: Vec<Node>,
    /// node indices sorted best first
    pub ranked: Vec<usize>,
    pub truncated: bool,
}

impl SearchResult {
    pub fn best(&self) -> &Node {
        &self.nodes[self.ranked[0]]
    }

    /// Node indices from the root (exclusive) down to `idx` (inclusive).
    pub fn path(&self, idx: usize) -> Vec<usize> {
        let mut p = vec![];
        let mut cur = Some(idx);
        while let Some(i) = cur {
            if self.nodes[i].parent.is_none() {
                break;
            }
            p.push(i);
            cur = self.nodes[i].parent;
        }
        p.reverse();
        p
    }

    /// Codec names of the chain leading to `idx`.
    pub fn chain_names(&self, idx: usize) -> Vec<String> {
        self.path(idx).iter().map(|&i| self.codecs[self.nodes[i].codec.unwrap()].name.clone()).collect()
    }

    /// "base64 -> rot13 -> text"
    pub fn chain_label(&self, idx: usize) -> String {
        let mut names = self.chain_names(idx);
        if names.is_empty() {
            names.push("(input as-is)".into());
        }
        let tail = if std::str::from_utf8(&self.nodes[idx].data).is_ok() { "text" } else { "bytes" };
        format!("{} -> {}", names.join(" -> "), tail)
    }

    /// Children of `idx`, best subtree first.
    pub fn children(&self, idx: usize) -> Vec<usize> {
        let mut c: Vec<usize> = (0..self.nodes.len()).filter(|&i| self.nodes[i].parent == Some(idx)).collect();
        c.sort_by(|&a, &b| self.nodes[b].best_below.total_cmp(&self.nodes[a].best_below));
        c
    }
}

fn transform_allowed(codecs: &[Codec], prev: Option<usize>, next: &Codec) -> bool {
    match prev.map(|p| &codecs[p]) {
        Some(p) if p.kind == Kind::Transform => p.name == "reverse" && next.name != "reverse",
        _ => true,
    }
}

fn letters(data: &[u8]) -> usize {
    data.iter().filter(|b| b.is_ascii_alphabetic()).count()
}

/// Explore decoder chains starting from `input` and rank every distinct output.
pub fn search(input: &[u8], opts: &SearchOptions) -> SearchResult {
    let codecs = all_codecs();
    let root_score = plausibility(input).total;
    let mut nodes = vec![Node {
        data: input.to_vec(),
        parent: None,
        codec: None,
        depth: 0,
        score: root_score,
        penalty: 0.0,
        rank: root_score,
        best_below: root_score,
    }];
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    seen.insert(input.to_vec());
    let mut queue = VecDeque::from([0usize]);
    let mut truncated = false;

    'outer: while let Some(idx) = queue.pop_front() {
        let (depth, prev_codec) = (nodes[idx].depth, nodes[idx].codec);
        if depth >= opts.max_depth {
            continue;
        }
        if prev_codec.is_some_and(|c| codecs[c].kind == Kind::Terminal) {
            continue;
        }
        let data = nodes[idx].data.clone();
        if std::str::from_utf8(&data).is_err() {
            continue; // every decoder works on text
        }
        for (ci, codec) in codecs.iter().enumerate() {
            if codec.kind == Kind::Transform {
                if data.len() > 100_000 {
                    continue; // cipher guessing on huge blobs is slow and almost never right
                }
                let enough = if codec.name == "rot47" || codec.name == "reverse" {
                    data.iter().filter(|b| b.is_ascii_graphic()).count() >= 2
                } else {
                    letters(&data) >= 2
                };
                if !enough || !transform_allowed(&codecs, prev_codec, codec) {
                    continue;
                }
            }
            let Some(out) = codec.decode(&data) else { continue };
            if !seen.insert(out.clone()) {
                continue;
            }
            let mut score = plausibility(&out).total;
            if codec.kind == Kind::Terminal {
                score = score.max(0.95);
            }
            let d = depth + 1;
            let mut penalty = nodes[idx].penalty + opts.depth_penalty;
            if codec.kind == Kind::Transform {
                // a cipher step must clearly improve readability to be believed
                penalty += 0.03;
                if score < nodes[idx].score + 0.1 {
                    penalty += 0.15;
                }
            }
            let rank = score - penalty;
            nodes.push(Node { data: out, parent: Some(idx), codec: Some(ci), depth: d, score, penalty, rank, best_below: rank });
            queue.push_back(nodes.len() - 1);
            if nodes.len() >= opts.max_nodes {
                truncated = true;
                break 'outer;
            }
        }
    }

    // propagate best subtree rank upward (children always come after parents)
    for i in (1..nodes.len()).rev() {
        let p = nodes[i].parent.unwrap();
        if nodes[i].best_below > nodes[p].best_below {
            nodes[p].best_below = nodes[i].best_below;
        }
    }
    let mut ranked: Vec<usize> = (0..nodes.len()).collect();
    ranked.sort_by(|&a, &b| nodes[b].rank.total_cmp(&nodes[a].rank).then(nodes[a].depth.cmp(&nodes[b].depth)));
    SearchResult { codecs, nodes, ranked, truncated }
}

/// Apply an explicit list of decoders in order (no search).
pub fn decode_chain(input: &[u8], chain: &[Codec]) -> Result<Vec<u8>, String> {
    let mut cur = input.to_vec();
    for c in chain {
        cur = c.decode(&cur).ok_or_else(|| format!("step '{}' could not decode its input", c.name))?;
    }
    Ok(cur)
}

/// Apply encoders in order: `base64,hex` means base64 first, then hex of that.
pub fn encode_chain(input: &[u8], chain: &[Codec]) -> Result<Vec<u8>, String> {
    let mut cur = input.to_vec();
    for c in chain {
        cur = c.encode(&cur).map_err(|e| format!("{}: {}", c.name, e))?;
    }
    Ok(cur)
}
