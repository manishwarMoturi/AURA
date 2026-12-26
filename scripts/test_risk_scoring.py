"""
Synthetic unit tests for the adaptive risk scoring engine (contracts,
normalisation, adapters, aggregation, corroboration, banding, coverage,
configuration). No CERT data and no database are used here; see
test_risk_integration.py for tests on real CERT records.
"""

from __future__ import annotations

import numpy as np

from risk_test_common import (Recorder, check, expect_raises, signal, synthetic_config, synthetic_norm,  # noqa: E402
                              ueba_json)
from backend.services.risk_scoring.adapters import (  # noqa: E402
    DOMAIN_BIT, build_contributions, semantic_contribution, ueba_contribution_one, xgb_driving_domains)
from backend.services.risk_scoring.aggregation import aggregate, assign_bands, final_bands  # noqa: E402
from backend.services.risk_scoring.configuration import ConfigError  # noqa: E402
from backend.services.risk_scoring.contracts import Contribution, RiskAssessment  # noqa: E402
from backend.services.risk_scoring.engine import RiskScoringEngine  # noqa: E402
from backend.services.risk_scoring.normalization import NormalizationTables, PercentileMap, tail_contribution  # noqa: E402

R = Recorder("risk_scoring_unit")
NAMES = ["xgboost", "ueba", "isolation_forest", "semantic_reviewed"]
cfg, norm = synthetic_config(), synthetic_norm()
eng = RiskScoringEngine(cfg, norm)
NAN = np.nan
LOG, DEV, HTTP, EMAIL, FILE = (DOMAIN_BIT[d] for d in ("logon", "device", "http", "email", "file"))


# --- contracts -----------------------------------------------------------
@R.test("contribution: ok requires a value in [0,1]; unavailable statuses carry None")
def _():
    expect_raises(ValueError, lambda: Contribution("xgboost", "v", "ok"))
    expect_raises(ValueError, lambda: Contribution("xgboost", "v", "ok", 1.2))
    expect_raises(ValueError, lambda: Contribution("xgboost", "v", "failed", 0.0))
    expect_raises(ValueError, lambda: Contribution("xgboost", "v", "not_available", 0.0))
    expect_raises(ValueError, lambda: Contribution("xgboost", "v", "weird"))
    z = Contribution("xgboost", "v", "ok", 0.0)
    na = Contribution("xgboost", "v", "not_available")
    check(z.available and z.contribution == 0.0 and not na.available and na.contribution is None)


@R.test("assessment contract: not_assessed has no score/band; incomplete never low; scores 0..100")
def _():
    base = dict(employee_id="E", activity_date="2010-01-04", scoring_version="v", band_basis="daily", coverage=1.0,
                contributions=[], corroboration={}, temporal={}, warnings=[], versions={}, accumulated_score=0.0)
    expect_raises(ValueError, lambda: RiskAssessment(status="not_assessed", daily_score=1.0, band=None, **base))
    expect_raises(ValueError, lambda: RiskAssessment(status="incomplete", daily_score=1.0, band="low", **base))
    expect_raises(ValueError, lambda: RiskAssessment(status="complete", daily_score=101.0, band="high", **base))
    a = RiskAssessment(status="complete", daily_score=5.0, band="low", **base)
    check("not a probability" in a.disclaimer)


# --- normalisation -------------------------------------------------------
@R.test("percentile map is monotone, mid-rank, and needs >= 100 fitted values")
def _():
    m = PercentileMap.fit(np.arange(1000.0), "x", "t")
    p = m.percentile([-5, 0, 499.5, 999, 5000])
    check(np.all(np.diff(p) >= 0) and p[0] == 0.0 and p[-1] == 1.0 and abs(p[2] - 0.5) < 0.01, p)
    expect_raises(ValueError, lambda: PercentileMap.fit(np.arange(50.0), "x", "t"))
    t = tail_contribution([0.5, 0.9, 0.95, 1.0], 0.9)
    check(list(np.round(t, 3)) == [0.0, 0.0, 0.5, 1.0], t)


@R.test("normalisation artifact is sha256-pinned (tampering rejected)")
def _():
    import tempfile
    from pathlib import Path
    with tempfile.TemporaryDirectory() as d:
        f = Path(d) / "n.json"
        sha = norm.save(f)
        NormalizationTables.load(f, sha)
        f.write_text(f.read_text().replace("synthetic", "edited"), encoding="utf-8")
        expect_raises(ValueError, lambda: NormalizationTables.load(f, sha), "sha256")


# --- adapters -------------------------------------------------------------
@R.test("XGBoost adapter keeps raw score, classification and the unchanged 0.9271 threshold; percentile != probability")
def _():
    c = eng.assess(signal(score=0.95))[0].contributions[0]
    d = c["details"]
    check(c["source"] == "xgboost" and d["raw_score"] == 0.95 and d["classification"] == "suspicious")
    check(abs(d["threshold"] - 0.927122175693512) < 1e-12 and "not a probability" in d["note"])


@R.test("XGBoost evidence domains come from positive SHAP mass (top-5)")
def _():
    bits = xgb_driving_domains([{"feature": "usb_connect", "shap_value": 2.0},
                                {"feature": "http_visits", "shap_value": -3.0},
                                {"feature": "after_hours_logon", "shap_value": 0.1}])
    check(bits == DEV, bits)
    check(xgb_driving_domains([]) == 0)


@R.test("missing XGBoost score -> not_available (never zero)")
def _():
    s = signal(score=None)
    s["xgboost_not_scored_reason"] = "required features missing"
    c = build_contributions(s, cfg, norm)[0]
    check(c.status == "not_available" and c.contribution is None, c)


@R.test("failing adapter -> status failed, not zero risk")
def _():
    s = signal(ueba="{not json")
    by = {c.source: c for c in build_contributions(s, cfg, norm)}
    check(by["ueba"].status == "failed" and by["ueba"].contribution is None, by["ueba"])


@R.test("UEBA: correlated metrics counted once (USB total + USB after hours = one group)")
def _():
    one = ueba_contribution_one(signal(ueba=ueba_json([{"metric": "usb_connect", "z": 6.0},
                                                       {"metric": "logon_count", "z": 4.0}])), cfg)
    both = ueba_contribution_one(signal(ueba=ueba_json([{"metric": "usb_connect", "z": 6.0},
                                                        {"metric": "usb_connect_after_hours", "z": 6.0},
                                                        {"metric": "logon_count", "z": 4.0}])), cfg)
    check(abs(one.contribution - both.contribution) < 1e-12, (one.contribution, both.contribution))


@R.test("UEBA: ordinary activity alone (after hours, USB, job sites) is capped")
def _():
    c = ueba_contribution_one(signal(ueba=ueba_json([{"metric": "after_hours_logon", "z": 10.0},
                                                     {"metric": "usb_connect", "z": 10.0},
                                                     {"metric": "http_job_sites", "z": 10.0}])), cfg)
    check(c.contribution <= cfg.ueba["ordinary_only_cap"] + 1e-12, c.contribution)
    c2 = ueba_contribution_one(signal(ueba=ueba_json([{"metric": "after_hours_logon", "z": 10.0},
                                                      {"metric": "removable_media_file_copies", "z": 10.0}])), cfg)
    check(c2.contribution > cfg.ueba["ordinary_only_cap"], c2.contribution)


@R.test("UEBA: novel jump vs constant history is finite and bounded (no division by zero)")
def _():
    c = ueba_contribution_one(signal(ueba=ueba_json([{"metric": "removable_media_file_copies", "z": None,
                                                      "delta": 1e9}])), cfg)
    check(0 < c.contribution <= 1 and np.isfinite(c.contribution), c.contribution)


@R.test("UEBA: cold start -> insufficient_history (not zero); decreases are not risk")
def _():
    c = ueba_contribution_one(signal(ueba=ueba_json([], n_insufficient=10)), cfg)
    check(c.status == "insufficient_history" and c.contribution is None)
    d = ueba_contribution_one(signal(ueba=ueba_json([{"metric": "logon_count", "z": -8.0,
                                                      "direction": "decrease"}])), cfg)
    check(d.status == "ok" and d.contribution == 0.0)


@R.test("UEBA: compact stored deviations without direction/delta -> failed, never silently zero")
def _():
    import json as _j
    compact = _j.loads(ueba_json([{"metric": "removable_media_file_copies", "z": None, "delta": 15}]))
    for m in compact["metrics"]:
        m.pop("direction"), m.pop("delta_vs_median")
    by = {c.source: c for c in build_contributions(signal(ueba=_j.dumps(compact)), cfg, norm)}
    check(by["ueba"].status == "failed" and by["ueba"].contribution is None, by["ueba"])
    a, _ = eng.assess(signal(ueba=_j.dumps(compact)))
    check(a.status == "incomplete" and a.band != "low", (a.status, a.band))


@R.test("semantic: only true_positive reviews count; no reviews -> not_available")
def _():
    check(semantic_contribution(signal(reviewed=[]), cfg).status == "not_available")
    fp = [{"review_outcome": "false_positive", "similarity": 0.99, "activity_date": "2010-01-01"}]
    check(semantic_contribution(signal(reviewed=fp), cfg).status == "not_available")
    tp = [{"review_outcome": "true_positive", "similarity": 0.95, "activity_date": "2010-01-01"}]
    on = synthetic_config(sources=cfg.sources | {"semantic_reviewed": cfg.sources["semantic_reviewed"] |
                                                 {"activated": True}})
    c = semantic_contribution(signal(reviewed=tp), on)
    check(c.status == "ok" and abs(c.contribution - 0.5) < 1e-9, c)
    check(semantic_contribution(signal(reviewed=None), cfg).status == "not_available")


@R.test("semantic activation gate: a confirmed review does NOT enter the score unless the config opts in")
def _():
    tp = [{"review_outcome": "true_positive", "similarity": 0.99, "activity_date": "2010-01-01"}]
    c = semantic_contribution(signal(reviewed=tp), cfg)          # no 'activated' key -> inactive
    check(c.status == "not_available" and c.contribution is None and c.details["activated"] is False, c)
    a_with, _ = eng.assess(signal(score=0.3, reviewed=tp))
    a_without, _ = eng.assess(signal(score=0.3, reviewed=[]))
    check(a_with.daily_score == a_without.daily_score and a_with.band == a_without.band)
    from backend.services.risk_scoring.engine import RiskScoringEngine as _E
    frozen = _E().config                                        # the frozen production config
    check(not frozen.sources["semantic_reviewed"].get("activated", False), "risk_v1.0 must not activate semantic")


# --- aggregation ----------------------------------------------------------
@R.test("all three aggregation methods stay in [0,100] and are monotone in each input")
def _():
    rng = np.random.default_rng(1)
    C = np.column_stack([rng.random(500), rng.random(500), rng.random(500), np.full(500, NAN)])
    bits = np.tile([DEV, LOG | FILE, 7, 0], (500, 1))
    for m in ("weighted_mean_corroboration", "noisy_or", "max_corroboration_bonus"):
        s, *_ = aggregate(C, bits, NAMES, cfg, m)
        s2, *_ = aggregate(np.column_stack([np.minimum(C[:, 0] + 0.1, 1), C[:, 1:]]), bits, NAMES, cfg, m)
        check(np.all((s >= 0) & (s <= 100)) and np.all(s2 >= s - 1e-9), m)


@R.test("zero-weight Isolation Forest does not change the score; optional sources never make it incomplete")
def _():
    C = np.array([[0.3, 0.4, 1.0, NAN], [0.3, 0.4, 0.0, NAN]])
    bits = np.array([[DEV, LOG, 7, 0]] * 2)
    s, cov, st, _ = aggregate(C, bits, NAMES, cfg)
    check(s[0] == s[1] and list(st) == ["complete", "complete"] and list(cov) == [1.0, 1.0], (s, st))


@R.test("missing required source -> incomplete with reduced coverage; both missing -> not_assessed")
def _():
    C = np.array([[0.2, NAN, NAN, NAN], [NAN, NAN, NAN, NAN]])
    s, cov, st, _ = aggregate(C, np.zeros((2, 4), int), NAMES, cfg)
    check(st[0] == "incomplete" and abs(cov[0] - 0.5) < 1e-12 and st[1] == "not_assessed" and np.isnan(s[1]))
    bands, _, withheld = assign_bands(np.array([0.0, NAN]), st, {"corroborated": np.zeros(2, bool),
                                                                "extreme_single_source": np.zeros(2, bool)}, cfg)
    check(bands[0] is None and withheld[0] and bands[1] is None, bands)


@R.test("corroboration requires non-duplicated evidence (shared-domain agreement does not count)")
def _():
    C = np.array([[0.8, 0.8, NAN, NAN]] * 3)
    bits = np.array([[DEV, DEV, 7, 0],            # same evidence
                     [DEV | LOG, DEV, 7, 0],      # UEBA adds nothing XGBoost lacks
                     [DEV, DEV | FILE, 7, 0]])    # still: XGBoost has nothing UEBA lacks
    _, _, _, corr = aggregate(C, bits, NAMES, cfg)
    check(not corr["corroborated"].any() and corr["agreement_on_shared_evidence_only"].all())
    bits2 = np.array([[DEV | HTTP, LOG | FILE, 7, 0]])
    _, _, _, corr2 = aggregate(C[:1], bits2, NAMES, cfg)
    check(corr2["corroborated"][0])
    c3 = synthetic_config(corroboration=cfg.corroboration | {"overlap_rule": "any_difference"})
    _, _, _, corr3 = aggregate(C, bits, NAMES, c3)
    check(list(corr3["corroborated"]) == [False, True, True])


@R.test("uncorroborated high score capped at medium; extreme single source may reach high (review priority)")
def _():
    C = np.array([[0.9, 0.9, NAN, NAN], [1.0, 1.0, NAN, NAN]])
    bits = np.array([[DEV, DEV, 7, 0], [DEV, DEV, 7, 0]])
    s, _, st, corr = aggregate(C, bits, NAMES, cfg)
    b, capped, _ = assign_bands(s, st, corr, cfg)
    check(b[0] == "medium" and capped[0], (b, capped))
    check(b[1] == "high" and corr["extreme_single_source"][1], b)        # extreme alone: high, not critical


@R.test("accumulated bands never produce critical; critical requires that day's own evidence")
def _():
    c = synthetic_config(band_basis="max", bands_accumulated={"medium": 10.0, "high": 30.0})
    out = final_bands(np.array(["low", "critical", "medium"], dtype=object), np.array([99.0, 0.0, 35.0]),
                      np.array(["complete"] * 3), c)
    check(list(out) == ["high", "critical", "high"], out)


# --- configuration ---------------------------------------------------------
@R.test("configuration validation rejects inconsistent settings")
def _():
    bad = [dict(aggregation_method="mean"), dict(bands={"medium": 60, "high": 50, "critical": 90}),
           dict(sources=cfg.sources | {"xgboost": {"weight": 0.0, "required": True, "cutoff": 0.5}}),
           dict(sources={k: v | {"required": False} for k, v in cfg.sources.items()}),
           dict(temporal=cfg.temporal | {"half_life_days": 0}), dict(band_basis="max"),
           dict(sources=cfg.sources | {"magic": {"weight": 1, "required": False, "cutoff": 0.5}}),
           dict(ueba=cfg.ueba | {"group_weights": {"usb": -1}})]
    for b in bad:
        expect_raises(ConfigError, lambda b=b: synthetic_config(**b))


@R.test("configurations are immutable: derive() creates a new version and a new content hash")
def _():
    c2 = cfg.derive("risk_test_v2", bands={"medium": 25.0, "high": 55.0, "critical": 92.0})
    check(cfg.bands["medium"] == 20.0 and c2.scoring_version == "risk_test_v2")
    check(cfg.content_sha256() != c2.content_sha256())
    expect_raises(Exception, lambda: setattr(cfg, "band_basis", "max"))


@R.test("engine: normal day -> complete, low; same input -> same output (deterministic)")
def _():
    s = signal(score=0.001, ueba=ueba_json([{"metric": "logon_count", "z": 0.2, "notable": False}]))
    a1, _ = eng.assess(s)
    a2, _ = eng.assess(s)
    check(a1.status == "complete" and a1.band == "low" and a1.to_dict() == a2.to_dict(), a1.band)


@R.test("engine: XGBoost miss caught by UEBA on non-overlapping evidence")
def _():
    s = signal(score=0.2, shap=[{"feature": "http_visits", "shap_value": 0.5}],
               ueba=ueba_json([{"metric": "removable_media_file_copies", "z": 10.0},
                               {"metric": "emails_sent", "z": 8.0}, {"metric": "logon_count", "z": 6.0}]))
    a, _ = eng.assess(s)
    x = a.contributions[0]
    check(x["details"]["classification"] == "normal", x["details"])
    check(a.daily_score > cfg.bands["medium"], a.daily_score)


@R.test("engine: XGBoost finding without UEBA corroboration: moderate -> capped at medium; extreme -> high, never critical")
def _():
    quiet = ueba_json([{"metric": "logon_count", "z": 0.3, "notable": False}])
    pm = norm.maps["xgboost"]
    x_mod = float(np.interp(0.97, pm.knots_pct, pm.knots_value))      # percentile ~0.97 -> contribution ~0.7
    a, _ = eng.assess(signal(score=x_mod, ueba=quiet))
    check(a.status == "complete" and a.band in ("low", "medium"), (a.daily_score, a.band))
    b, _ = eng.assess(signal(score=0.99, ueba=quiet))
    check(b.corroboration["extreme_single_source"] and not b.corroboration["corroborated"], b.corroboration)
    check(b.band == "high", b.band)
    check(any("Extreme single-source" in w for w in b.warnings), b.warnings)


@R.test("engine: cold-start employee -> incomplete with explicit warning, never low")
def _():
    a, _ = eng.assess(signal(score=0.001, ueba=ueba_json([], n_insufficient=13)))
    check(a.status == "incomplete" and a.band != "low", (a.status, a.band))
    check(any("Incomplete" in w for w in a.warnings) and any("ueba" in w for w in a.warnings))


R.save()
