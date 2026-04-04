# ML Design Notes — Phase 4

This document explains **why** the ML layer of this tool is built the way
it is. It exists so that when a recruiter or interviewer asks *"OK, you
ran some sklearn — defend your choices"*, the answer is already here in
writing.

---

## Why Isolation Forest (and not an Autoencoder / VAE / LLM)

1. **Data-efficient.** Isolation Forest produces usable separations on
   only hundreds of samples. A deep autoencoder typically needs tens of
   thousands of labelled examples to beat a tree-based baseline — we
   don't have that, and neither does a real new SOC deployment in its
   first month.
2. **Explainable.** Every alert ships with the top-3 features that made
   the sample anomalous, computed as the largest |z-score| deviations
   from the training-time median. An analyst can glance at the alert and
   see *"unique_ips was 4σ above baseline"* — something a black-box
   autoencoder reconstruction error cannot tell you.
3. **Standard in SOC.** Isolation Forest is the widely-accepted starting
   point in commercial UEBA products (Splunk MLTK, Elastic ML). Picking
   it signals you know what the industry actually runs, not just what is
   fashionable in a research paper.

## Why DBSCAN alongside Isolation Forest

Isolation Forest gives a *per-sample* anomaly score. DBSCAN on the same
features (after `StandardScaler`) gives us *cluster* structure: if three
users all look anomalous in a similar way, they land in the same cluster
and we can investigate them as a single campaign rather than three
unrelated alerts. Noise points (`label = -1`) are our per-sample
outliers, which cross-validates the IsolationForest output.

## Why a stats-hybrid beaconing detector (not ML)

C2 beaconing is a *deterministic* pattern — connections at regular
intervals with low inter-arrival variance. You don't need a model for
that; you need:

* count ≥ 20 connections per (src, dst) pair
* coefficient of variation (`std / mean`) of intervals < 0.15
* median interval in a plausible window (10 s – 1 h)

This is cheap, interpretable, and produces zero false positives on
bursty web traffic. An ML model on the same task would hallucinate and
demand more tuning than it's worth.

---

## False Positive Rate & Tuning

This is the single most important slide for a security-ML interview.

### What `contamination=0.05` means

The Isolation Forest `contamination` parameter is the **assumed fraction
of anomalies in the training data**. At 0.05 we are telling the model:
"calibrate your decision boundary so that roughly the top 5% of the
training set is flagged as anomalous."

* Set too high (say 0.15) → the boundary moves inward, benign activity
  gets flagged, analyst gets alert fatigue, real attacks get ignored in
  the noise.
* Set too low (say 0.005) → the boundary moves outward, only the most
  extreme outliers are caught, you miss everything subtle.

### How I would tune in production

1. **Start at 0.05** (our current default). That is the accepted UEBA
   starting point.
2. **Ship with a rolling 30-day clean training window.** Exclude any
   events already referenced by existing rule-based alerts — the
   training data must represent *normal*, not past incidents. Our
   `collect_excluded_event_ids_from_alerts()` helper does exactly this.
3. **Measure precision after 2 weeks of analyst feedback.** Track every
   ML-IF-001 alert against the analyst's dispositions (true positive /
   false positive / benign). Plot precision over time.
4. **Adjust.** If precision stabilises below 20 %, drop contamination to
   0.02; if analysts say we're missing campaigns, push up to 0.07. Never
   jump by more than one step at a time.
5. **Re-train monthly** on the most recent clean window. Behavior drifts
   — the model that was correct a month ago is stale today.

### Honest statement (include this in the README too)

> On fully synthesized data, precision is not a meaningful metric. Real
> calibration requires labelled analyst feedback on weeks of production
> traffic. The numbers reported in this repo demonstrate that the
> pipeline **works end-to-end**, not that it is production-grade at any
> particular false-positive rate.

This disclaimer is exactly what a senior SOC engineer wants to hear in
an interview: you're not overclaiming; you understand the gap between
"it runs sklearn" and "it protects a company".

---

## Feature set — why these 30 features

| Feature | Why it matters |
|---|---|
| `h00..h23` (24) | Captures diurnal pattern; admin logging in at 3am looks nothing like their normal 10am. |
| `unique_ips` | Credential stuffing and compromised accounts widen the IP footprint. |
| `unique_endpoints` | Lateral movement / recon visits new services. |
| `total_bytes` | Exfil detection, when firewall byte counts are available. |
| `fail_success_ratio` | Brute-force and password-spray push this ratio >>1. |
| `median_interval_seconds` | Automation heartbeat is very small; humans are not. |
| `interval_variance_seconds` | Complements the median — low variance = automation. |

30 features is the right order of magnitude for ~100–500 training
samples. Going higher (50+ features) risks the curse of dimensionality
on a small training set.

---

## What Phase 4 deliberately does NOT do

* **No deep learning.** See first section.
* **No labelled training.** Anomaly detection only. Labels belong to
  Phase 5 (MITRE mapping) and Phase 8 (reports with analyst dispositions).
* **No online / streaming model.** We re-train monthly. Real streaming
  UEBA is a product, not a homework project — showing maturity here
  means knowing the limit, not faking it.
