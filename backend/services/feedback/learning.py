"""Controlled offline feedback learning (Phase 9b, Part D).

What this module does
* states the learning policy BEFORE any experiment: minimum sample, per-class minimum, reviewer contribution cap,
  non-alert audit sampling, the bounded candidate search space and the acceptance guard;
* turns eligible employee-day labels (feedback_eligibility_v1, `eligibility.training_samples`) into weighted samples;
* estimates, from feedback only, how many reviewed-positive days a configuration would surface at a FIXED alert
  volume (inverse-probability / Horvitz-Thompson estimate over the reviewed sample);
* builds candidate configurations as NEW versions derived from the frozen parent (risk_v1.0 is never mutated) and
  hashes them exactly as migration 009 does (canonical jsonb text, `canonical.config_sha256`).

What it never does
* write to any table, publish or activate a configuration, retrain a model, or change a threshold in force;
* treat analyst feedback as ground truth (it is reviewed judgement; simulated feedback is labelled as such);
* produce a candidate when feedback is insufficient: it returns status `insufficient_feedback` instead.
"""

from __future__ import annotations

import copy
import itertools
from collections import Counter
from dataclasses import dataclass, field

import numpy as np

from backend.services.feedback.canonical import candidate_config_from_row, config_sha256
from backend.services.feedback.eligibility import POLICY_VERSION, DayLabel

LEARNING_POLICY_VERSION = "feedback_learning_v1"


@dataclass(frozen=True)
class LearningPolicy:
    """Fixed before experimentation (recorded in every result)."""
    min_eligible: int = 30                 # eligible binary-labelled employee-days
    min_per_class: int = 10                # each of label 1 and label 0
    reviewer_cap: float = 0.35             # max share of total sample weight attributable to one reviewer
    nonalert_audit_rate: float = 0.03      # random audit review of non-alert days (to see missed incidents)
    bootstrap_reps: int = 500
    guard_quantile: float = 0.05           # lower bound of (candidate - baseline) estimated positives must be > 0
    min_relative_gain: float = 0.02        # and the point estimate must gain >= 2 % reviewed-positive days
    # bounded search space: the only parameters a candidate may change (everything else = parent)
    search_space: dict = field(default_factory=lambda: {
        "ueba.k": (1.5, 2.0, 3.0, 4.0),
        "sources.ueba.weight": (0.5, 1.0, 1.5),
        "normalization.tail_start.xgboost": (0.85, 0.9, 0.95),
    })
    # parameters that may NOT be changed by feedback learning in this phase
    frozen_parameters: tuple = ("models", "xgboost_threshold", "aggregation_method", "band_basis",
                                "isolation_forest.weight (stays 0)", "semantic_reviewed contribution (stays disabled)",
                                "corroboration rules", "temporal half-life / gain", "normalization tables")

    def to_json(self) -> dict:
        return {"version": LEARNING_POLICY_VERSION, "eligibility_policy": POLICY_VERSION,
                "min_eligible": self.min_eligible, "min_per_class": self.min_per_class,
                "reviewer_cap": self.reviewer_cap, "nonalert_audit_rate": self.nonalert_audit_rate,
                "bootstrap_reps": self.bootstrap_reps, "guard_quantile": self.guard_quantile,
                "min_relative_gain": self.min_relative_gain,
                "search_space": {k: list(v) for k, v in self.search_space.items()},
                "frozen_parameters": list(self.frozen_parameters),
                "workload_rule": "every configuration is compared at the SAME alert volume: the number of days the "
                                 "frozen baseline alerts on in that cohort (label-free)"}


POLICY = LearningPolicy()


# ----------------------------------------------------------------------------------------------- samples
@dataclass(frozen=True)
class Sample:
    key: tuple                 # (employee, activity_date)
    label: int                 # 1 / 0 (eligible only)
    inclusion_prob: float      # probability the day was reviewed (1 for alerted days, audit rate otherwise)
    reviewer: str              # reviewer whose judgement determined the label (proposer / resolver)
    weight: float = 1.0        # 1/p after the reviewer cap


def build_samples(labels: list[DayLabel], inclusion_prob: dict, reviewer_of: dict,
                  policy: LearningPolicy = POLICY) -> list[Sample]:
    """One sample per eligible employee-day (labels already de-duplicated by the eligibility policy)."""
    out = []
    for x in labels:
        if x.status != "eligible" or x.label not in (0, 1):
            continue
        k = (x.employee_id, x.activity_date)
        out.append(Sample(k, int(x.label), float(inclusion_prob[k]), reviewer_of.get(k, "unknown")))
    return cap_reviewers(out, policy.reviewer_cap)


def cap_reviewers(samples: list[Sample], cap: float) -> list[Sample]:
    """Weights 1/p, then iteratively scale down any reviewer whose share of total weight exceeds `cap`."""
    if not samples:
        return []
    w = np.array([1.0 / s.inclusion_prob for s in samples])
    rv = np.array([s.reviewer for s in samples])
    names = sorted(set(rv))
    if len(names) * cap < 1.0:            # cap infeasible with this few reviewers: equalise shares instead
        cap = 1.0 / len(names)
    for _ in range(50):
        tot = w.sum()
        share = {r: w[rv == r].sum() / tot for r in names}
        over = [r for r in names if share[r] > cap + 1e-9]
        if not over:
            break
        for r in over:
            others = tot - w[rv == r].sum()
            target = cap / (1 - cap) * others          # weight that makes this reviewer's share == cap
            w[rv == r] *= target / w[rv == r].sum()
    return [Sample(s.key, s.label, s.inclusion_prob, s.reviewer, float(wi)) for s, wi in zip(samples, w)]


def sufficiency(samples: list[Sample], policy: LearningPolicy = POLICY) -> dict:
    n1 = sum(1 for s in samples if s.label == 1)
    n0 = sum(1 for s in samples if s.label == 0)
    reasons = []
    if len(samples) < policy.min_eligible:
        reasons.append(f"{len(samples)} eligible samples < {policy.min_eligible}")
    if n1 < policy.min_per_class:
        reasons.append(f"{n1} positive samples < {policy.min_per_class}")
    if n0 < policy.min_per_class:
        reasons.append(f"{n0} negative samples < {policy.min_per_class}")
    shares = Counter()
    for s in samples:
        shares[s.reviewer] += s.weight
    tot = sum(shares.values()) or 1.0
    return {"status": "sufficient" if not reasons else "insufficient_feedback", "reasons": reasons,
            "eligible": len(samples), "positive": n1, "negative": n0,
            "max_reviewer_weight_share": round(max(shares.values()) / tot, 4) if shares else None,
            "reviewers": len(shares)}


# ----------------------------------------------------------------------------------------------- estimation
def estimated_positives(alert_keys: set, samples: list[Sample]) -> float:
    """Horvitz-Thompson estimate of reviewed-positive days inside `alert_keys` (feedback only, no ground truth)."""
    return float(sum(s.weight for s in samples if s.label == 1 and s.key in alert_keys))


def compare_to_baseline(cand_alerts: set, base_alerts: set, samples: list[Sample], policy: LearningPolicy = POLICY,
                        seed: int = 0) -> dict:
    """Estimated gain (candidate - baseline) in reviewed-positive days at equal alert volume, with a bootstrap
    over the reviewed sample. Days that both configurations alert on cancel out."""
    pos = [s for s in samples if s.label == 1]
    diff = np.array([s.weight * ((s.key in cand_alerts) - (s.key in base_alerts)) for s in pos], dtype=float)
    base = estimated_positives(base_alerts, samples)
    gain = float(diff.sum())
    rng = np.random.default_rng(seed)
    n_all = len(samples)
    if n_all == 0:
        return {"gain": 0.0, "lower": 0.0, "baseline": 0.0, "relative_gain": 0.0}
    # resample the WHOLE reviewed sample (negatives contribute 0 to the difference but keep the sample size honest)
    contrib = np.zeros(n_all)
    idx_pos = [i for i, s in enumerate(samples) if s.label == 1]
    contrib[idx_pos] = diff
    boots = np.array([contrib[rng.integers(0, n_all, n_all)].sum() for _ in range(policy.bootstrap_reps)])
    lower = float(np.quantile(boots, policy.guard_quantile))
    return {"gain": round(gain, 4), "lower": round(lower, 4), "baseline": round(base, 4),
            "relative_gain": round(gain / base, 4) if base > 0 else None}


def guard_passes(cmp: dict, policy: LearningPolicy = POLICY) -> bool:
    return cmp["lower"] > 0 and (cmp["relative_gain"] or 0) >= policy.min_relative_gain


# ----------------------------------------------------------------------------------------------- candidates
def grid(policy: LearningPolicy = POLICY) -> list[dict]:
    keys = list(policy.search_space)
    return [dict(zip(keys, vals)) for vals in itertools.product(*(policy.search_space[k] for k in keys))]


def params_of(cfg_json: dict, policy: LearningPolicy = POLICY) -> dict:
    return {"ueba.k": cfg_json["ueba"]["k"], "sources.ueba.weight": cfg_json["sources"]["ueba"]["weight"],
            "normalization.tail_start.xgboost": cfg_json["normalization"]["tail_start"]["xgboost"]}


def derive_candidate(parent, params: dict, version: str, provenance: dict):
    """A NEW ScoringConfig changing only search-space parameters; the parent object is not mutated."""
    allowed = set(POLICY.search_space)
    if set(params) - allowed:
        raise ValueError(f"parameters outside the bounded search space: {sorted(set(params) - allowed)}")
    d = parent.to_json()
    ueba, sources, norm = copy.deepcopy(d["ueba"]), copy.deepcopy(d["sources"]), copy.deepcopy(d["normalization"])
    ueba["k"] = float(params["ueba.k"])
    sources["ueba"]["weight"] = float(params["sources.ueba.weight"])
    norm["tail_start"]["xgboost"] = float(params["normalization.tail_start.xgboost"])
    return parent.derive(version, ueba=ueba, sources=sources, normalization=norm,
                         provenance={**provenance, "parent_version": parent.scoring_version})


def changes_from(parent, params: dict) -> list[dict]:
    p0 = params_of(parent.to_json())
    return [{"path": k, "from": p0[k], "to": params[k]} for k in params if params[k] != p0[k]]


def candidate_sha256(cfg) -> str:
    """Same canonical hash migration 009 computes for risk_config_candidates.config (aura_config_canonical)."""
    from backend.database.repositories import risk_config_row
    c = cfg.to_json()
    return config_sha256(candidate_config_from_row(risk_config_row(c, "0" * 64)))
