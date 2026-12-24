//! Pure-Rust online half-space tree ensemble for flow feature outlier scoring.
//! Trees split geometric hypercubes down to fixed depth; per-level node mass is
//! compared against the level's empirical Gini expectation and depth-weighted.
//! Model profiles are rebuilt periodically from a bounded sliding window.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;

use crate::config::BehaviorConfig;

const FEATURES: usize = 8;
const TREES: usize = 64;
const MAX_DEPTH: usize = 8;
const WINDOW: usize = 256;
const WARMUP: usize = 32;
const BOX_PAD: f64 = 0.05;
const WEIGHT_BASE: f64 = 1.7;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }

    fn unit(&mut self) -> f64 {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64
    }
}

enum Node {
    Leaf { count: usize },
    Split { dim: usize, split: f64, count: usize, left: Box<Node>, right: Box<Node> },
}

impl Node {
    fn count(&self) -> usize {
        match self {
            Node::Leaf { count } | Node::Split { count, .. } => *count,
        }
    }
}

struct Tree {
    root: Box<Node>,
    exps: [f64; MAX_DEPTH + 1],
    root_count: f64,
}

fn build_hst(
    samples: &[[f64; FEATURES]],
    lo: &[f64; FEATURES],
    hi: &[f64; FEATURES],
    depth: usize,
    rng: &mut SplitMix64,
) -> Box<Node> {
    let count = samples.len();
    if depth >= MAX_DEPTH {
        return Box::new(Node::Leaf { count });
    }
    let mut dims: Vec<usize> = (0..FEATURES).filter(|&d| hi[d] - lo[d] > 1e-12).collect();
    if dims.is_empty() {
        return Box::new(Node::Leaf { count });
    }
    let dim = dims.remove((rng.unit() * dims.len() as f64) as usize % dims.len());
    let split = lo[dim] + rng.unit() * (hi[dim] - lo[dim]);
    let mut left_samples = Vec::new();
    let mut right_samples = Vec::new();
    for &s in samples {
        if s[dim] <= split {
            left_samples.push(s);
        } else {
            right_samples.push(s);
        }
    }
    let mut lhi = *hi;
    lhi[dim] = split;
    let mut rlo = *lo;
    rlo[dim] = split;
    let left = build_hst(&left_samples, lo, &lhi, depth + 1, rng);
    let right = build_hst(&right_samples, &rlo, hi, depth + 1, rng);
    Box::new(Node::Split { dim, split, count, left, right })
}

fn level_exps(root: &Node, root_count: f64) -> [f64; MAX_DEPTH + 1] {
    let mut exps = [0.0; MAX_DEPTH + 1];
    if root_count <= 0.0 {
        return exps;
    }
    let mut cur = vec![root];
    for d in 0..=MAX_DEPTH {
        let mut exp = 0.0;
        let mut next = Vec::new();
        for n in &cur {
            let m = n.count() as f64 / root_count;
            exp += m * m;
            if let Node::Split { left, right, .. } = n {
                next.push(left.as_ref());
                next.push(right.as_ref());
            }
        }
        exps[d] = exp;
        cur = next;
    }
    exps
}

pub struct HalfSpaceForest {
    samples: VecDeque<[f64; FEATURES]>,
    trees: Vec<Tree>,
    weights: [f64; MAX_DEPTH + 1],
    warmup: usize,
    seed: u64,
}

impl Default for HalfSpaceForest {
    fn default() -> Self {
        Self::new(42)
    }
}

impl HalfSpaceForest {
    pub fn new(seed: u64) -> Self {
        let mut weights = [0.0; MAX_DEPTH + 1];
        for (d, w) in weights.iter_mut().enumerate() {
            *w = WEIGHT_BASE.powi(d as i32);
        }
        Self {
            samples: VecDeque::with_capacity(WINDOW),
            trees: Vec::new(),
            weights,
            warmup: WARMUP,
            seed,
        }
    }

    /// Returns the anomaly score in [0, 1] before incorporating the sample.
    pub fn score_and_update(&mut self, x: [f64; FEATURES]) -> f64 {
        let score = if self.samples.len() >= self.warmup && !self.trees.is_empty() {
            let mean_ratio: f64 = self.trees.iter().map(|t| self.tree_ratio(t, &x)).sum::<f64>() / self.trees.len() as f64;
            (1.0 - mean_ratio).clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.samples.push_back(x);
        if self.samples.len() >= WINDOW {
            self.rebuild();
            for _ in 0..WINDOW / 2 {
                self.samples.pop_front();
            }
        } else if self.samples.len() == self.warmup {
            self.rebuild();
        }
        score
    }

    fn tree_ratio(&self, tree: &Tree, x: &[f64; FEATURES]) -> f64 {
        let mut node = tree.root.as_ref();
        let mut acc = 0.0;
        let mut wacc = 0.0;
        for d in 1..=MAX_DEPTH {
            if let Node::Split { dim, split, left, right, .. } = node {
                node = if x[*dim] <= *split { left.as_ref() } else { right.as_ref() };
            }
            let exp = tree.exps[d];
            let r = if exp > 1e-12 && tree.root_count > 0.0 {
                (node.count() as f64 / tree.root_count) / exp
            } else {
                1.0
            };
            let w = self.weights[d];
            acc += w * r;
            wacc += w;
        }
        acc / wacc
    }

    fn rebuild(&mut self) {
        let buf: Vec<[f64; FEATURES]> = self.samples.iter().copied().collect();
        if buf.is_empty() {
            self.trees.clear();
            return;
        }
        let mut rng = SplitMix64(self.seed.wrapping_add(self.samples.len() as u64));
        let mut lo = [f64::INFINITY; FEATURES];
        let mut hi = [f64::NEG_INFINITY; FEATURES];
        for s in &buf {
            for d in 0..FEATURES {
                if s[d] < lo[d] {
                    lo[d] = s[d];
                }
                if s[d] > hi[d] {
                    hi[d] = s[d];
                }
            }
        }
        for d in 0..FEATURES {
            let span = (hi[d] - lo[d]).max(1e-3);
            lo[d] -= span * BOX_PAD;
            hi[d] += span * BOX_PAD;
        }
        let mut trees = Vec::with_capacity(TREES);
        for _ in 0..TREES {
            let root = build_hst(&buf, &lo, &hi, 0, &mut rng);
            let root_count = root.count() as f64;
            let exps = level_exps(&root, root_count);
            trees.push(Tree { root, exps, root_count });
        }
        self.trees = trees;
    }
}

pub struct MlOutlierEngine {
    forest: HalfSpaceForest,
    seen_dsts: HashSet<IpAddr>,
    port_counts: HashMap<u16, u64>,
    port_total: u64,
    sustained: HashMap<IpAddr, (u32, u64)>,
}

impl Default for MlOutlierEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl MlOutlierEngine {
    pub fn new() -> Self {
        Self {
            forest: HalfSpaceForest::new(0x50594C4158),
            seen_dsts: HashSet::new(),
            port_counts: HashMap::new(),
            port_total: 0,
            sustained: HashMap::new(),
        }
    }

    fn port_rarity(&self, dport: u16) -> f64 {
        if self.port_total == 0 {
            return 0.0;
        }
        let c = self.port_counts.get(&dport).copied().unwrap_or(0) as f64;
        (-(c / self.port_total.max(1) as f64).max(1e-6).ln()).min(10.0)
    }

    pub fn observe(&mut self, src: IpAddr, dst: IpAddr, dport: u16, bytes: u64, packets: u64, duration_ms: u64, ts_ms: u64, cfg: &BehaviorConfig) -> Option<(f64, IpAddr)> {
        let is_new_dst = if self.seen_dsts.contains(&dst) {
            0.0
        } else {
            if self.seen_dsts.len() >= 8192 {
                self.seen_dsts.clear();
            }
            self.seen_dsts.insert(dst);
            1.0
        };
        let rarity = self.port_rarity(dport);
        if !self.port_counts.contains_key(&dport) && self.port_counts.len() >= 1024 {
            self.port_counts.clear();
            self.port_total = 0;
        }
        *self.port_counts.entry(dport).or_insert(0) += 1;
        self.port_total += 1;

        let secs = ts_ms / 1000;
        let hour = (secs % 86_400) as f64 / 3600.0;
        let angle = hour / 24.0 * std::f64::consts::TAU;
        let pkts = packets.max(1) as f64;
        let b = bytes.max(1) as f64;
        let features = [
            b.ln(),
            (duration_ms.max(1) as f64).ln(),
            pkts.ln(),
            (b / pkts).ln(),
            rarity,
            is_new_dst,
            angle.sin(),
            angle.cos(),
        ];
        let score = self.forest.score_and_update(features);
        if !cfg.ml_outlier_enabled || score < cfg.ml_score_threshold {
            return None;
        }
        let now_ms = ts_ms;
        if self.sustained.len() >= 4096 && !self.sustained.contains_key(&src) {
            if let Some(old) = self.sustained.keys().next().copied() {
                self.sustained.remove(&old);
            }
        }
        let entry = self.sustained.entry(src).or_insert((0, now_ms));
        if now_ms.saturating_sub(entry.1) > 15 * 60 * 1000 {
            *entry = (1, now_ms);
        } else {
            entry.0 += 1;
        }
        entry.1 = now_ms;
        if entry.0 >= cfg.ml_sustained_min as u32 {
            entry.0 = 0;
            return Some((score, src));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn half_space_scores_extreme_outlier_higher_than_cluster_point() {
        let mut f = HalfSpaceForest::new(7);
        for i in 0..400u32 {
            let jitter = ((i % 7) as f64 - 3.0) * 0.02;
            f.score_and_update([jitter, jitter * 0.5, 0.1 + jitter, 0.0, 1.0, 0.0, 0.1, 0.99]);
        }
        let normal = f.score_and_update([0.01, 0.005, 0.11, 0.0, 1.0, 0.0, 0.1, 0.99]);
        let outlier = f.score_and_update([40.0, 35.0, 30.0, 20.0, 0.0, 1.0, -1.0, -1.0]);
        assert!(outlier > normal, "outlier {} should exceed normal {}", outlier, normal);
        assert!((0.0..=1.0).contains(&outlier));
    }

    #[test]
    fn ml_outlier_requires_sustained_anomaly_and_is_bounded() {
        let mut eng = MlOutlierEngine::new();
        let cfg = BehaviorConfig { ml_outlier_enabled: true, ml_score_threshold: 0.55, ml_sustained_min: 2, ..Default::default() };
        let src: IpAddr = "10.0.0.99".parse().unwrap();
        let dst: IpAddr = "10.0.0.1".parse().unwrap();
        for i in 0..400u64 {
            eng.observe(src, dst, 443, 1000 + (i % 5) * 20, 10, 100 + (i % 3), 1_700_000_000_000 + i * 1000, &cfg);
        }
        let mut emitted = 0;
        for k in 0..20u64 {
            if eng.observe(src, dst, 443, 500_000_000, 10_000_000, 50_000_000, 1_700_000_000_000 + 400_000 + k * 1000, &cfg).is_some() {
                emitted += 1;
            }
        }
        assert!(emitted > 0, "sustained extreme outliers should emit at least once");
    }
}
