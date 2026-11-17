# RFC-001: Machine Learning Pipeline Integrity & Temporal Safety (ML-PITS)
**Standard Specification for Provenance-Aware Verification in Machine Learning Systems**  
**Version:** 1.0-draft  
**Author:** Fayo Ibrahim (<contact@neuron-lab.org>)  
**Status:** Standards Track / Draft Specification  
**Reference Implementation:** PyCheck 1.2.1+  
**Date:** November 2026  

---

## 1. Abstract & Scope

General-purpose static analyzers (e.g., Flake8, Ruff) inspect lexical syntax and style conventions, treating variables as fungible references. In statistical machine learning, quantitative finance, and decision-critical AI pipelines, syntactic validity does not imply causal validity: a pipeline can be 100% PEP 8 compliant while harboring catastrophic lookahead leakage, test-partition contamination, or broken provenance.

This RFC standardizes **Machine Learning Pipeline Integrity & Temporal Safety (ML-PITS)**: a formal specification defining the theoretical and operational requirements for verifying that no future information or evaluation data reaches training or inference sinks across multi-file Python source graphs and serialized artifact boundaries.

---

## 2. The Five Pillars of ML-PITS

| Pillar | Verification Boundary | Core Requirement |
|---|---|---|
| **1. Temporal Integrity** | Non-anticipation filtration constraint: $X_t \in \mathcal{F}_t$ | No feature evaluated at time $t$ incorporates information from $\tau > t$. |
| **2. Partition Integrity** | Strict isolation between $\mathcal{D}_{\text{train}}$ and $\mathcal{D}_{\text{test}}$ | No test partition reaches training sinks or fits data transformers. |
| **3. Provenance Integrity** | Inter-module transformation traceability | Variable transformations and object receivers are tracked without symbol drift. |
| **4. Causal Integrity** | Invariant constraints over causal assumptions | Prohibits post-treatment conditioning, target inclusion, and selection on outcome. |
| **5. Audit Integrity** | Independent, verifiable artifact certificates | Lineage manifests sealed with cryptographic digests and digital signatures. |

---

## 3. Mathematical Foundations of Temporal Integrity

### 3.1 Filtration Measurability
Temporal safety cannot be expressed via statistical independence ($X_t \perp \!\!\! \perp S_{>t}$), as legitimate features are frequently autocorrelated with future values. Instead, temporal non-anticipation is formally defined using a **filtered probability space** $(\Omega, \mathcal{F}, \{\mathcal{F}_t\}_{t \ge 0}, \mathbb{P})$:

$$\boxed{X_t \text{ is } \mathcal{F}_t\text{-measurable}}$$

where the filtration $\mathcal{F}_t = \sigma(\{S_\tau : \tau \le t\})$ represents the $\sigma$-algebra of all information legitimately observed and available on or before time $t$.

### 3.2 Event Time vs. Availability Time
In high-stakes distributed systems, observation occurs after event generation:
* **Event Timestamp** ($t_{\text{event}}$): The wall-clock time at which the real-world phenomenon occurred.
* **Availability Timestamp** ($t_{\text{avail}}$): The earliest wall-clock time at which the observation was recorded, ingested, and queryable:
  $$t_{\text{avail}} = t_{\text{event}} + \delta_{\text{lag}} \quad (\delta_{\text{lag}} \ge 0)$$

**ML-PITS Invariant**: A feature evaluated at reference timestamp $t_{\text{ref}}$ may incorporate an observation $S$ if and only if:
$$t_{\text{avail}}(S) \le t_{\text{ref}}$$
Using $t_{\text{event}} \le t_{\text{ref}}$ when $\delta_{\text{lag}} > 0$ constitutes an **Ingestion-Lag Temporal Leak**.

---

## 4. Abstract Taint Lattice & Column-Indexed Domain

### 4.1 Product Lattice Structure
Dataflow tracking operates over a product lattice $\mathcal{T} = \mathcal{P}(\text{TaintSource}) \times \mathcal{P}(\text{ContaminationSource})$.

* **Partial Order** ($\sqsubseteq$):
  $$(a, b) \sqsubseteq (c, d) \iff a \subseteq c \;\land\; b \subseteq d$$
* **Join Operator** ($\sqcup$):
  $$(a, b) \sqcup (c, d) = (a \cup c,\; b \cup d)$$
* **Meet Operator** ($\sqcap$):
  $$(a, b) \sqcap (c, d) = (a \cap c,\; b \cap d)$$
* **Bottom Element** ($\bot$): $(\emptyset, \emptyset)$ — Clean, validated training data.
* **Top Element** ($\top$): $(\text{AllTaints}, \text{AllContaminations})$ — Fatally compromised variable.

```
                       ⊤ (Dual Taint & Contamination)
                      / \
                     /   \
  Future-Tainted (F001)   Test-Contaminated (F002)
                     \   /
                      \ /
                    ⊥ (Clean / Sound Data)
```

### 4.2 Column-Indexed Abstract State for DataFrames
To prevent false-positive contamination where accessing clean columns in a partially tainted DataFrame raises spurious warnings, the abstract state of a DataFrame $\mathcal{L}_{\text{DF}}$ is defined as a column map:

$$\mathcal{L}_{\text{DF}} = \text{Map}(\text{ColumnName}, \mathcal{T})$$

For an assignment `df = pd.DataFrame({'safe': x_1, 'dangerous': x_2})`:
$$\mathcal{L}_{\text{DF}}['\text{safe}'] = \mathcal{L}(x_1)$$
$$\mathcal{L}_{\text{DF}}['\text{dangerous}'] = \mathcal{L}(x_2)$$

* **Subscript Transfer Function**:
  $$\mathcal{L}(df['\text{safe}']) = \mathcal{L}_{\text{DF}}['\text{safe}'] \sqcup \mathcal{L}_{\text{global}}(df)$$
  where $\mathcal{L}_{\text{global}}(df)$ captures whole-table transformations (e.g., `df.shift(-1)`). Accessing `df['safe']` yields $\bot$ even if `df['dangerous']` is $\tau$.
* **Aggregate DataFrame State**:
  $$\mathcal{L}_{\text{aggregate}}(df) = \bigsqcup_{c \in \text{Columns}} \mathcal{L}_{\text{DF}}[c] \sqcup \mathcal{L}_{\text{global}}(df)$$

---

## 5. Interprocedural Provenance & Object Isolation

1. **Cycle-Safe AST Resolution**: Inter-module imports traverse candidate roots (`local`, `src/`, `root`). Circular import dependencies ($A \leftrightarrow B$) are guarded via an AST memory cache and a `visited_files` set. Traversal terminates deterministically with zero recursion loops.
2. **Receiver-Level Instance Isolation**: For `eng_clean = Alpha(clean)` and `eng_tainted = Alpha(tainted)`:
   - $\mathcal{L}(\text{eng\_clean}) = \bot$
   - $\mathcal{L}(\text{eng\_tainted}) = \tau$
   - Calling `eng_clean.transform()` evaluates receiver $\bot \implies$ Output is clean (0 false positives).
   - Calling `eng_tainted.transform()` evaluates receiver $\tau \implies$ Emits `F001`.
3. **Positional Tuple Unpacking**: For `clean_f, tainted_f = extract(df)`, the engine pairs target variables with return AST expressions by positional index $i$:
   $$\mathcal{L}(\text{clean\_f}) = \mathcal{L}(\text{ret.elts}[0]) = \bot$$
   $$\mathcal{L}(\text{tainted\_f}) = \mathcal{L}(\text{ret.elts}[1]) = \tau$$

---

## 6. Artifact Lineage Architecture

ML-PITS separates static dataflow analysis from runtime physical artifact materialization:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        PHASE 1: STATIC ANALYSIS                        │
│                                                                        │
│  export.py ──> Identifies Tainted Export ──> Binds Prospective Manifest│
│               (.to_parquet("features.parquet"))                        │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                       PHASE 2: RUNTIME EXECUTION                       │
│                                                                        │
│  Pipeline Executes ──> File Materialized ──> SHA-256 Digest Computed   │
│                        ("features.parquet")   Sealed in Manifest       │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                   PHASE 3: DOWNSTREAM STATIC ANALYSIS                  │
│                                                                        │
│  train.py ──> Verifies Live Digest ──> Re-hydrates Taint ──> Flags Sink│
│              (pd.read_parquet(...))    into df              (model.fit)│
└────────────────────────────────────────────────────────────────────────┘
```

### The Four Security Guarantees
1. **Content Integrity**: Verified via SHA-256 digest of the raw artifact bytes on disk.
2. **Manifest Authenticity**: Verified via Ed25519 digital signature of `.pycheck_lineage.json`.
3. **Artifact Identity**: Enforced via canonical filesystem path normalization and Content-Addressed Storage (CAS) identifiers.
4. **Execution Consistency**: Mitigated against Time-of-Check to Time-of-Use (TOCTOU) by reading from immutable snapshots or CAS paths.

---

## 7. Formal Verification Semantics

| Operation | AST Target | Pre-condition | Abstract Effect / Diagnostic |
|---|---|---|---|
| **Future Shift** | `df.shift(-k)` ($k > 0$) | Any | Generates $\tau_{\text{shift}} = \text{Taint}(\text{"shift(-k)"})$. |
| **Backfill** | `df.bfill()`, `fillna('bfill')` | Any | Generates $\tau_{\text{bfill}} = \text{Taint}(\text{"backfill"})$. |
| **Split** | `train_test_split(df)` | Input $\bot$ | Binds $\mathcal{D}_{\text{train}}$ to targets $[0, 2]$, $\mathcal{D}_{\text{test}}$ to targets $[1, 3]$. |
| **Contamination** | `pd.concat([tr, te])` | $te \in \mathcal{D}_{\text{test}}$ | Generates $\kappa = \text{Contamination}(\text{"concat test partition"})$. |
| **Estimator Sink** | `model.fit(X, y)` | $X \sqsupseteq \tau$ | Emits **`F001` (Fatal)**: Future taint flows into estimator. |
| **Estimator Sink** | `model.fit(X, y)` | $X \sqsupseteq \kappa$ | Emits **`F002` (Fatal)**: Test contamination flows into estimator. |
| **Persistence Sink**| `df.to_parquet(path)` | $df \sqsupseteq \tau \lor \kappa$ | Emits `F001`/`F002` at export; seals artifact in lineage state. |
| **Lineage Seal** | `pd.read_parquet(path)`| Hash drift | Emits **`L001` (Fatal)**: Artifact modified out-of-band. |

---

## 8. Cryptographic Certificate & Key Protocol

### 8.1 Lineage Manifest Schema (`.pycheck_lineage.json`)
```json
{
  "$schema": "https://neuron-lab.org/schemas/pycheck/lineage-v1.json",
  "version": "1.0",
  "pipeline_id": "alpha-features-v4",
  "timestamp": 1731829000.512,
  "signer_key_id": "key-prod-signer-2026",
  "signature_ed25519": "c7f93b8...",
  "artifacts": {
    "features.parquet": {
      "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
      "size_bytes": 1048576,
      "mtime": 1731828995.12,
      "taint": "shift() with negative period",
      "contamination": null
    }
  }
}
```

### 8.2 Key Distribution, Rotation & Rollback Defense
1. **Public Key Pinning**: Downstream verification points pin authorized public keys via `.pycheck/pubkeys.json`.
2. **Rollback Defense**: Each manifest includes a monotonically increasing `sequence_number` and `valid_until` UTC epoch timestamp. Manifests older than the currently recorded high-water mark are rejected.
3. **Key Revocation**: Compromised keys are published in a local `.pycheck/revocations.json` containing the revoked `key_id` and revocation timestamp.

---

## 9. Tri-State Soundness Model & Audit Outcomes

Any audit evaluation yields exactly one of three states:

```
                    ┌─────────────────────────┐
                    │      VERIFICATION       │
                    └────────────┬────────────┘
                                 │
         ┌───────────────────────┼───────────────────────┐
         ▼                       ▼                       ▼
    [ VERIFIED ]            [ VIOLATED ]           [ UNVERIFIABLE ]
   Exit Code: 0            Exit Code: 1            Exit Code: 3
 Zero leaks detected      Fatal F/T/L rules      Dynamic code, opaque
 All seals intact.       triggered in pipeline.  C-ext, missing files.
```

### The Non-Downgrade Invariant
$$\boxed{\text{Unverifiable } \not\to \text{ Verified}}$$
If PyCheck encounters an unresolved dynamic import (`importlib.import_module`), runtime metaprogramming (`eval()`), or an unverified external artifact, it **must never silently pass**. It outputs `UNVERIFIABLE` (Exit Code 3), halting high-stakes CI pipelines.

---

## 10. Conformance Testing Suite (PITS-Bench)

To claim ML-PITS compliance, an engine must pass the standardized conformance test suite comprising three validation batteries:

1. **Battery A (Standard Rules)**: Complete coverage of canonical single-file patterns (`shift(-k)`, `bfill`, `train_test_split`).
2. **Battery B (Interprocedural & Architectural)**:
   - Module alias resolution (`import a as b`).
   - Mutual circular import recursion guard.
   - Positional return tuple unpacking.
   - Independent object receiver taint separation.
3. **Battery C (Adversarial Obfuscation & Lineage)**:
   - Dynamic reflection (`getattr(df, 'shift')(-1)`).
   - Container dictionary packing (`pd.DataFrame({'a': tainted})`).
   - Out-of-band artifact byte alteration detection (`L001`).
   - Tampered manifest detection.

---

## 11. Intellectual Honesty & Conclusion

A **Verified Lineage Certificate** certifies that analyzed Python source code and sealed serialized artifacts exhibit zero static dataflow reachability from future or test partitions to model training sinks. It is not an empirical proof that the real-world physical phenomenon obeys an unobserved Structural Causal Model.

By formally grounding ML safety in filtration measurability, column-indexed abstract domains, and cryptographic lineage seals, the **ML-PITS** specification establishes a verifiable engineering discipline for machine learning pipeline integrity.
