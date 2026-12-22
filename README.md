# PyCheck — ML Safety Analyzer

**37 registered rules. Zero runtime dependencies. Static checks for common ML data and validation mistakes.**

PyCheck is a static AST analyzer that flags supported patterns associated with **temporal lookahead bias**, **causal confusion**, and **unguarded uncertainty** in Python ML and trading scripts. It analyzes source code without executing it.

```bash
pip install pycheck-neuron
pycheck my_strategy.py
```

### Add to GitHub Actions in 30 Seconds (SARIF Code Scanning)

```yaml
- uses: neuronlabs-ai/pycheck@main
  with:
    path: .
    sarif: true
    upload-sarif: true # Requires security-events: write
```

---

## Verified Examples from Public Quant Codebases

Running PyCheck statically (no strategy execution or market data needed) across public quantitative finance repositories (`fastquant`, `freqtrade`, `freqtrade_strategies`, `quant_trading_jesuistm`) flags concrete, manually verified leakage bugs:

| Rule | Public Pattern Flagged | Why It Corrupts Evaluation |
| :--- | :--- | :--- |
| **`T001`** | `df['High'].shift(-1) <= df['High']` and `df['Close'].shift(-1) <= df['Close']` inside signal conditions | Next-bar highs/closes decide entries on the current bar |
| **`T010`** | `min_max_scaler.fit_transform(x)` inside full-history indicator population (`wtc.py`) | Future global min/max extremes bleed backward into historical indicator values |
| **`T010`** | `(df.pct_change() / df.pct_change().std()) < sigma` in full-dataset outlier filtering (`fastquant`) | Uses full-sample standard deviation computed across future + past rows |

*(Heuristic checks emit `[confidence: medium]` caveats, and v1.2.3 exempts train-partition dict keys like `dd['train_features']`, `LabelEncoder` class mapping, and `plot_*` visualization helpers to keep noise low.)*

---

## The Problem It Solves

Python executes data transformations without knowing whether they respect the intended time order. Leakage can make offline evaluation look better than live performance.

**Lookahead bias** can happen when future observations are used to create input features:
```python
# A future observation is written into a feature column.
df['future_feature'] = df['close'].shift(-1)   # ERROR[T001]: future data access
X_scaled = scaler.fit_transform(X)     # ERROR[T010]: test set leaks into training
cv = KFold(n_splits=5, shuffle=True)   # ERROR[T012]: shuffles time — leaks future
```

PyCheck reports supported patterns before the script runs. Review findings in context: some future shifts are intentional when constructing labels, and a static scan cannot prove a pipeline is leak-free.

```
=================================================================
  PyCheck — Python ML Safety Analyzer
  Scanning: strategy.py
  Rules: 37 active + Data Flow & Provenance Engine
=================================================================

  ERROR[T001]: .shift(-1) accesses data 1 rows INTO THE FUTURE
  --> strategy.py:4:23
     4 |  df['future_feature'] = df['close'].shift(-1)
                       ^^^^^^^^^^^
       help: Use .shift(1) to access past data instead

  ERROR[T010]: .fit_transform() on full dataset leaks test statistics into training
  --> strategy.py:8:11
     8 |  X_scaled = scaler.fit_transform(X)
                  ^^^^^^^^^^^
       help: Use .fit(X_train).transform(X_train), then .transform(X_test) separately

  ERROR[T012]: KFold() shuffles time-series data across folds, leaking future into training
  --> strategy.py:11:5
    11 |  cv = KFold(n_splits=5, shuffle=True)
              ^^^^^^^^^^^
       help: Use TimeSeriesSplit() for temporal cross-validation

-----------------------------------------------------------------
  Summary: 3 error(s), 0 warning(s)
  Review these 3 error-level findings before relying on this pipeline
-----------------------------------------------------------------
```

---

## What It Catches

### Temporal Leak Rules (22 rules — `T001`–`T022`)

| Rule | What It Catches | Severity |
|------|----------------|----------|
| `T001` | `.shift(-1)` used to construct feature data (including bound-method aliases like `sh = df.shift; sh(-1)`) | **Error** |
| `T002` | `train_test_split()` on time-series data without chronological ordering | **Error** |
| `T003` | `.rolling()` computed before the train/test split | Warning |
| `T004` | `.expanding()` computed before split | Warning |
| `T005` | `.pct_change(-1)` — future percent returns | **Error** |
| `T006` | `iloc[i + 1]` inside a loop — future index access | **Error** |
| `T007` | `.bfill()` — backward fill uses future to fill past | **Error** |
| `T008` | `.interpolate(method='cubic')` — non-causal interpolation | Warning |
| `T009` | `.rolling(center=True)` — centered window leaks future | **Error** |
| `T010` | `.fit_transform()` on full dataset — test leaks into train | **Error** |
| `T011` | `StandardScaler` / `MinMaxScaler` fitted before split | **Error** |
| `T012` | `KFold` instead of `TimeSeriesSplit` | **Error** |
| `T013` | `.resample()` on full dataset before split | Warning |
| `T014` | `.diff(-5)` — future difference computation | **Error** |
| `T015` | Negative `.shift()` inside `groupby().transform()` | **Error** |
| `T016` | `pd.merge_asof()` with `direction='nearest'` or `'forward'` | **Error** |
| `T017` | Target laundering & un-split target encoding (`regime_success_rate`) | **Error** |
| `T018` | In-sample target encoding via `.transform()` or un-split group means | **Error** |
| `T019` | `np.roll(arr, -k)` — negative shift rotates future data into present position | **Error** |
| `T020` | Shuffled K-fold cross-validation applied to chronologically sorted time-series data | **Error** |
| `T021` | Calibration using shuffled cross-validation on time-series data | Warning |
| `T022` | `cross_val_predict` using shuffled folds on time-series data | Warning |

### Causal Confusion Rules (7 rules — `C001`–`C007`)

| Rule | What It Catches | Severity |
|------|----------------|----------|
| `C001` | `.corr()` used as a basis for trading or treatment decisions | Warning |
| `C002` | Target column included as a feature | **Error** |
| `C003` | Post-treatment variable included in features | Warning |
| `C004` | Filtering by outcome variable — survivorship bias | **Error** |
| `C005` | `.dropna()` removing non-random rows — selection bias | Warning |
| `C006` | p-value threshold without multiple comparison correction | Warning |
| `C007` | `.corrwith()` used for causal feature selection | Warning |

### Uncertainty Rules (6 rules — `U001`–`U006`)

| Rule | What It Catches | Severity |
|------|----------------|----------|
| `U001` | `.predict()` without confidence or probability scores | Info |
| `U002` | Hardcoded decision threshold (e.g. `if pred > 0.5`) | Warning |
| `U003` | `.predict_proba()` without calibration check | Warning |
| `U004` | Single model without ensemble or uncertainty estimate | Info |
| `U005` | `.score()` evaluated on training data only | **Error** |
| `U006` | `.predict()` inside a production loop without guard | **Error** |

### Data Quality Rules (2 rules)

| Rule | What It Catches | Severity |
|------|----------------|----------|
| `D002` | `except: pass` — silently swallowed pipeline errors | Warning |
| `D003` | Magic numbers in data operations | Info |

---

## Data Flow & Provenance Tracking Engine

Beyond syntactic pattern matching, PyCheck includes a two-pass AST data flow engine that traces data lineage across reassignments, aliases, joins, and helper functions:

### 1. Future Taint Propagation (`F001`)
Traces future-leaked signals across multi-level variable indirection:
```python
future_ret = df['close'].shift(-1)        # Future taint source
signal     = future_ret - df['close']     # Taint propagates through arithmetic
model.fit(X, signal)                      # ERROR[F001]: tainted data reaches .fit() sink
```

### 2. Partition Provenance & Contamination (`F002`)
Identifies training partitions, test partitions, and cross-fold leakage:
```python
# Naming conventions alone are insufficient when variables get reassigned:
X_train = pd.concat([X_train, X_test])    # Tainted with test fold data
scaler.fit_transform(X_train)             # ERROR[F002]: test partition data in training sink
```

PyCheck follows:
- **Concatenation & Merges**: `pd.concat`, `np.concatenate`, `.append()`, `.merge()`, `.join()`.
- **Aliases**: `X_eval = X_test` followed by combination or fitting.
- **Inter-Procedural Helper Functions**: Functions returning expressions derived from test partition arguments.
- **Container & Framework Conventions**: Subscript train keys (e.g., `data_dictionary["train_features"]`), validation kwargs (`eval_set`, `validation_data`), and Freqtrade FreqAI (`&-` / `&s-`) label prefixes.

### 3. Heuristic Confidence & Review Caveats

Syntax-only static analysis involves an unavoidable precision/recall tradeoff. Structural rules (`T001`, `T005`–`T009`, `T012`, `T014`–`T016`, `T019`, `U005`) check explicit forward-looking or in-sample operations directly, whereas heuristic rules (`T002`–`T004`, `T010`–`T011`, `T013`, `T020`–`T022`, `C001`–`C007`, `U001`–`U004`, `U006`) emit `[confidence: medium]` diagnostics and a `[Caution]` summary note whenever cross-sectional workflows, causal slice windows, or post-split helper functions might cause false positives. PyCheck flags likely risks for human review rather than proving pipeline soundness.

---

## CLI Usage

```bash
pycheck script.py              # Errors + warnings (default)
pycheck script.py --info       # Include info-level diagnostics
pycheck script.py --quiet      # Errors only
pycheck script.py --json       # JSON output — pipe into CI/CD
pycheck --list                 # List all 37 rules
pycheck --help
```

### Jupyter Notebooks

Pass an `.ipynb` file or a directory containing notebooks. PyCheck analyzes code cells in order so data-flow analysis can follow names across cells. Each diagnostic includes `notebook_cell` (zero-based) and `notebook_cell_line` (one-based); terminal output displays the cell number starting at 1. SARIF and GitLab reports keep the source location and include cell coordinates in their metadata or description.

### Inline Rule Suppression

PyCheck supports standard inline suppression comments with audit reason annotations:

```python
# Specific rule suppression
df['future_feature'] = df['close'].shift(-1)  # pycheck: ignore[T001] reason: verified label-only use

# Multi-rule suppression with audit justification
signal = df[['close', 'target']].corr()  # pycheck: ignore[C001, C002] reason: exploratory EDA baseline

# Blanket ignore or flake8-style noqa
cv = KFold(n_splits=5, shuffle=True)  # pycheck: ignore
X_tr = scaler.fit_transform(X)         # noqa: T010
```

Both same-line trailing comments and line-above comments are supported.

Recognized target columns such as `target`, `label`, `y`, `next_close`, and `fwd_ret` (including `target_*`, `label_*`, and `y_*` variants) may use a negative shift to create labels. PyCheck keeps those values tainted: passing one as a feature still raises `F001`, while using it as the target argument to `.fit()` is allowed.

### Sink-Gated Precision Engine

To prevent false alarms during research and exploratory data analysis (EDA), PyCheck uses **AST sink-gating**:
- Exploratory display calls like `df[['feature', 'target']].head()`, `.plot()`, `.describe()`, and `print(...)` are recognized as safe inspection and will **never** trigger feature leakage (`C002`).
- The rule strictly guards actual modeling sinks (`X = ...`, `model.fit(...)`, `cross_validate(...)`).

### JSON Output (CI/CD Integration)

```bash
pycheck strategy.py --json | jq '[.[] | .[] | select(.severity == "error")]'
```

Returns a mapping from each scanned file path to its diagnostics:
```json
{
  "strategy.py": [
    {
      "line": 22,
      "col": 14,
      "severity": "error",
      "code": "T001",
      "message": ".shift(-5) accesses data 5 rows INTO THE FUTURE",
      "help": "Use .shift(5) to access past data instead"
    }
  ]
}
```

### Project Configuration (`pyproject.toml` or `.pycheck.toml`)

PyCheck automatically detects and respects project-level configuration in `pyproject.toml` or `.pycheck.toml`:

```toml
[tool.pycheck]
ignore = ["C001", "U002"]
exclude = ["tests", "legacy"]
info = false
quiet = false
```

Or override dynamically via CLI flags:
```bash
pycheck . --ignore C001,U002 --select T001,T010 -c pyproject.toml
```

### Modern Quant Stack Support (Polars, PyTorch, JAX)

PyCheck natively guards both Pandas and modern high-performance quantitative computing pipelines:
- **Polars Expression Engine**: Detects lookaheads in `pl.col("close").shift(n=-1)`, `pct_change(n=-1)`, `diff(n=-1)`, `backward_fill()`, `fill_null(strategy="backward")`, `rolling_mean(center=True)`, and `join_asof(strategy="forward" | "nearest")`.
- **Deep Learning Time Series**: Detects future tensor index rotation via `torch.roll(tensor, shifts=-N)` and `jnp.roll(arr, -N)`.

### Exit Codes

- `0` — No error-level findings detected in the scanned files
- `1` — Error-level findings detected
- `2` — Invalid CLI usage, unsupported file type, or no files found with `--require-files`
- `3` — Unverifiable (opaque dynamic code execution like `eval`/`exec` or unscanned local imports in `--audit` mode)

Clean integration with `make`, `pre-commit`, GitHub Actions, and GitLab CI.

---

## CI/CD Integrations

PyCheck natively exports into the **GitLab Code Quality** report format (`gl-codequality.json`), enabling quantitative teams, hedge funds, and enterprise banks to guard against lookahead bias directly in their Merge Requests.

```bash
# Output GitLab Code Quality JSON directly to stdout
pycheck . --gitlab

# Or write report artifact while printing directory summary in CI job trace
pycheck . --gitlab --output gl-codequality.json
```

### Turnkey `.gitlab-ci.yml`

Add this job to your repository to automatically block any Merge Request containing lookahead leaks:

```yaml
pycheck:
  stage: test
  image: python:3.11-slim
  before_script:
    - pip install pycheck-neuron
  script:
    - pycheck . --gitlab --output gl-codequality.json
  artifacts:
    reports:
      codequality: gl-codequality.json
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  allow_failure: false
```

GitLab will automatically annotate the Merge Request diff with red warnings on every line where temporal data leaks or unguarded point predictions are introduced.

The repository also includes a GitHub Actions composite action. It installs PyCheck from the action source, scans the requested path, and writes SARIF by default. SARIF upload is opt-in because GitHub code scanning requires repository support and the workflow's `security-events: write` permission.

```yaml
permissions:
  contents: read
  security-events: write # Needed only when upload-sarif is enabled

steps:
  - uses: actions/checkout@v4
  - uses: neuronlabs-ai/pycheck@main
    with:
      path: .
      fail-on-warning: false
      sarif: true
      upload-sarif: true
```

For production workflows, replace `@main` with a reviewed release tag or full commit SHA.

---

## Real-World Examples

The `examples/` directory contains recreations of actual ML disasters:

| File | What It Demonstrates |
|------|---------------------|
| `zillow_ibuying.py` | 11 bugs replicating the structural failures behind the $881M Zillow Offers write-down |
| `yfinance_strategy.py` | The classic quant blog tutorial: `shift(-5)` + `fit_transform` before split |
| `sentdex_tutorial.py` | A widely-shared ML tutorial with silent time-series cross-validation errors |
| `leaky_pipeline.py` | A complete end-to-end pipeline showing taint propagation across 4 variables |
| `clean_pipeline.py` | The correct version — 0 errors, 0 warnings |

---

## VS Code Extension

The `pycheck-vscode` extension runs analysis when a Python document opens, saves, or becomes active:

- Inline error markers on every flagged line
- Hover text with the rule message and available help
- A status-bar command to analyze the active Python file

---

---

## Team CI/CD Setup

PyCheck currently runs inside your own CI environment; it does not require a hosted PyCheck service or send your source code to a PyCheck server. The repository includes a GitHub Actions composite action (`action.yml`) and a GitLab CI example. Both run the CLI against checked-out code and return a failing job when error-level findings are present. Configure the resulting status check as a required check in your repository settings if you want to block merges.

The MIT CLI and its CI integrations remain available in the repository. Neuron Labs offers paid team onboarding and CI/CD rollout support by inquiry at [sales@neuron-lab.org](mailto:sales@neuron-lab.org). Hosted PR bots, centralized policy management, and automated billing are not currently provided.

---

## Related Project: NEURON

NEURON is a separate programming-language project. PyCheck analyzes Python source; it does not prove that Python code is safe or translate Python into NEURON.

| System | Role | Mechanism | Scope |
| :--- | :--- | :--- | :--- |
| **PyCheck** | Static analysis for existing Python code | AST rules and data-flow checks | Flags supported patterns; results need review |
| **NEURON** | Separate language and compiler | See its own documentation | Outside PyCheck's analysis scope |

Explore NEURON in its [own repository](https://github.com/neuronlabs-ai/neuron-lang).

---

## License

MIT — free for any use.

---

*PyCheck is a standalone static analyzer. Its findings depend on the patterns and code paths it can analyze.*
