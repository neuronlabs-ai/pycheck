# PyCheck — VS Code ML Safety Analyzer

<p align="center">
  <img src="https://raw.githubusercontent.com/neuronlabs-ai/pycheck/main/logo.jpg" alt="PyCheck Logo" width="128" height="128" />
</p>

<p align="center">
  <strong>Local static-analysis findings for common Python ML data and validation mistakes.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/pycheck-neuron/"><img src="https://img.shields.io/pypi/v/pycheck-neuron?color=blue&label=PyPI" alt="PyPI version"></a>
  <a href="https://github.com/neuronlabs-ai/pycheck"><img src="https://img.shields.io/badge/rules-37%20active-blueviolet" alt="Rules"></a>
  <a href="https://github.com/neuronlabs-ai/pycheck/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-green" alt="License"></a>
  <img src="https://img.shields.io/badge/dependencies-0-success" alt="Zero Dependencies">
</p>

---

## Why PyCheck?

Standard linters (`flake8`, `pylint`, `ruff`) focus on syntax, unused imports, and formatting. Python does not know whether a data transformation accidentally uses future observations.

PyCheck adds AST-based checks for selected patterns in ML and time-series code. Static checks can report suspicious code, but cannot establish that a model is valid or free of every form of leakage.

**PyCheck reports supported patterns in VS Code when a Python file is opened, saved, or focused.**

```python
# Standard linters see nothing wrong here.
# PyCheck can report supported patterns when the document is analyzed:

df['future_feature'] = df['close'].shift(-1)   # ❌ ERROR[T001]: Future data access
pl.col('close').shift(n=-1)            # ❌ ERROR[T001]: Polars lookahead leak
X_scaled = scaler.fit_transform(X)     # ❌ ERROR[T010]: Test data leaks into train
torch.roll(seq, shifts=-1)             # ❌ ERROR[T019]: Deep learning tensor future rotation
cv = KFold(n_splits=5, shuffle=True)   # ❌ ERROR[T012]: Shuffles time-series data
df['enc'] = df.groupby('cat')['y'].transform('mean') # ❌ ERROR[T018]: In-sample self-target leak
```

---

## Key Features

- **⚡ On-open and on-save analysis**: Runs when a Python file is opened, saved (`Ctrl+S`), or focused.
- **🔍 Hover diagnostics**: Hover over a finding to see its message and available help text.
- **📋 Problems Panel Integration**: All findings appear neatly organized under the VS Code Problems panel (`Ctrl+Shift+M`).
- **🛡️ Status Bar Indicator**: Click `$(shield) PyCheck` in the bottom status bar to analyze the active Python file.
- **Command Palette**: Run `PyCheck: Analyze Active Python File` to analyze the current Python document.
- **🔒 Local analysis**: Source analysis runs through the local Python interpreter. The extension does not upload source code.

---

## Getting Started

### 1. Install the Python Engine
PyCheck for VS Code uses the lightweight, zero-dependency `pycheck-neuron` Python package:

```bash
pip install -U pycheck-neuron
```

### 2. Open any Python ML or Trading Script
Open a `.py` file. PyCheck runs the installed CLI when the file opens, saves, or becomes active. Findings depend on supported patterns and the rules' known limitations.

---

## What It Catches (37 Rules)

These descriptions summarize rule intent. Checks rely on AST patterns and heuristics; they can miss unsupported code shapes and can flag intentional operations. Review findings before changing code.

### Temporal Leak Rules (22 Rules)
* **`T001`**: `.shift(-1)` — negative shift accesses future rows.
* **`T002`**: Random `train_test_split()` on time-series data.
* **`T003`**: `.rolling()` computed before partition splitting.
* **`T004`**: `.expanding()` computed before partition splitting.
* **`T005`**: `.pct_change(-1)` — future return calculations.
* **`T006`**: `iloc[i + 1]` future index lookups inside iterative loops.
* **`T007`**: `.bfill()` — backward fill leaking future values into past NaNs.
* **`T008`**: Non-causal interpolation (`method='cubic'`).
* **`T009`**: `.rolling(center=True)` — centered windows leaking future context.
* **`T010`**: `.fit_transform()` on un-split dataset.
* **`T011`**: Scalers fitted on test or full dataset.
* **`T012`**: `KFold` instead of temporal splits (`TimeSeriesSplit`).
* **`T013`**: `.resample()` on full dataset before splitting.
* **`T014`**: Future `.diff(-n)` access.
* **`T015`**: Negative shift inside `groupby().transform()`.
* **`T016`**: `merge_asof` with forward or nearest direction.
* **`T017`**: Target laundering across un-split partitions.
* **`T018`**: **In-sample self-target encoding leaks** (`groupby().transform('mean')`, `TargetEncoder(cv=None)`).
* **`T019`**: `np.roll(arr, -k)` rotates future values into the present.
* **`T020`**: Shuffled K-fold validation on chronologically sorted time-series data.
* **`T021`**: Calibration using shuffled cross-validation on time-series data.
* **`T022`**: `cross_val_predict` using shuffled folds on time-series data.

### Causal Confusion Rules (7 Rules)
* **`C001`**: `.corr()` used as decision criteria for trading or treatment.
* **`C002`**: Target column included in feature matrix inputs.
* **`C003`**: Conditioning on post-treatment colliders/mediators.
* **`C004`**: Selection on outcome variable (survivorship bias).
* **`C005`**: Non-random `.dropna()` causing sample selection bias.
* **`C006`**: Multiple hypothesis testing without Family-Wise Error Rate correction.
* **`C007`**: `.corrwith()` used for causal feature selection.

### Uncertainty & Data Quality Rules (8 Rules)
* **`U001`**: `.predict()` without confidence / probability calibration.
* **`U002`**: Hardcoded decision boundaries (e.g. `if pred > 0.5`).
* **`U003`**: `.predict_proba()` without Brier score or calibration curve.
* **`U004`**: Single point estimate model without ensemble or uncertainty bounds.
* **`U005`**: Model evaluation evaluated on training partition only.
* **`U006`**: Unguarded `.predict()` inside real-time loop.
* **`D002`**: Silent exceptions (`except: pass`) hiding pipeline corruption.
* **`D003`**: Undocumented magic constants in financial calculations.

---

## Configuration Settings

You can customize PyCheck in your VS Code `settings.json`:

| Setting | Default | Description |
| :--- | :--- | :--- |
| `pycheck.enabled` | `true` | Enable or disable PyCheck analysis |
| `pycheck.pythonPath` | `"python"` | Custom path to your Python interpreter (e.g. inside a conda or venv) |
| `pycheck.showInfo` | `false` | Include informational findings |
| `pycheck.ignore` | `""` | Comma-separated rule codes to ignore |
| `pycheck.select` | `""` | Comma-separated rule codes to run exclusively |

---

## License & Community

- **License**: MIT
- **GitHub Repository**: [github.com/neuronlabs-ai/pycheck](https://github.com/neuronlabs-ai/pycheck)
- **PyPI Package**: [pypi.org/project/pycheck-neuron](https://pypi.org/project/pycheck-neuron)
- **Related project**: [NEURON Programming Language](https://github.com/neuronlabs-ai/neuron-lang) is maintained separately; this extension only analyzes Python files.
