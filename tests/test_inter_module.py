"""
Tests for PyCheck cross-file and inter-module taint & provenance propagation.
"""

import os
from pycheck.analyzer import analyze_file


def test_cross_file_future_shift_propagation(tmp_path):
    feat_py = tmp_path / "features.py"
    feat_py.write_text("""
import pandas as pd

def make_signal(df):
    return df['close'].shift(-1)
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import LinearRegression
from features import make_signal

df = pd.DataFrame({'close': [1, 2, 3, 4, 5]})
df['signal'] = make_signal(df)
y = df['close']
model = LinearRegression()
model.fit(df[['signal']], y)
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    codes = [d['code'] for d in diags]
    assert 'F001' in codes
    f001_diags = [d for d in diags if d['code'] == 'F001']
    assert any("make_signal" in d['message'] for d in f001_diags)


def test_cross_file_module_attribute_call(tmp_path):
    feat_py = tmp_path / "features.py"
    feat_py.write_text("""
import pandas as pd

def make_signal(df):
    return df['close'].shift(-1)
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import LinearRegression
import features

df = pd.DataFrame({'close': [1, 2, 3, 4, 5]})
df['signal'] = features.make_signal(df)
y = df['close']
model = LinearRegression()
model.fit(df[['signal']], y)
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    codes = [d['code'] for d in diags]
    assert 'F001' in codes
    f001_diags = [d for d in diags if d['code'] == 'F001']
    assert any("features.make_signal" in d['message'] for d in f001_diags)


def test_cross_file_test_contamination_propagation(tmp_path):
    feat_py = tmp_path / "transforms.py"
    feat_py.write_text("""
def combine_partitions(train_df, test_df):
    return train_df + test_df.mean()
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import LinearRegression
from transforms import combine_partitions

X_train = pd.DataFrame({'a': [1, 2]})
X_test = pd.DataFrame({'a': [3, 4]})
y_train = pd.Series([1, 2])

X_clean = combine_partitions(X_train, X_test)
model = LinearRegression()
model.fit(X_clean, y_train)
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    codes = [d['code'] for d in diags]
    assert 'F002' in codes
    f002_diags = [d for d in diags if d['code'] == 'F002']
    assert any("combine_partitions" in d['message'] for d in f002_diags)


def test_cross_file_clean_helper_zero_leakage(tmp_path):
    feat_py = tmp_path / "features.py"
    feat_py.write_text("""
import pandas as pd

def make_safe_signal(df):
    return df['close'].shift(1)
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import LinearRegression
from features import make_safe_signal

df = pd.DataFrame({'close': [1, 2, 3, 4, 5]})
df['safe_sig'] = make_safe_signal(df)
y = df['close']
model = LinearRegression()
model.fit(df[['safe_sig']], y)
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    errors = [d for d in diags if d['severity'] == 'error']
    assert len(errors) == 0


def test_cross_file_class_method_and_dict_container(tmp_path):
    engine_py = tmp_path / "alpha_engine.py"
    engine_py.write_text("""
import pandas as pd

class AlphaEngine:
    def __init__(self, data):
        self.data = data

    def get_signal(self):
        return self.data['close'].shift(-1)
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import Ridge
from alpha_engine import AlphaEngine

df = pd.DataFrame({'close': [1, 2, 3, 4, 5]})
engine = AlphaEngine(df)
sig = engine.get_signal()
y = df['close']

model = Ridge()
# Test dict-to-DataFrame container propagation:
model.fit(pd.DataFrame({'s': sig}), y)
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    codes = [d['code'] for d in diags]
    assert 'F001' in codes
    f001_msgs = [d['message'] for d in diags if d['code'] == 'F001']
    assert any("get_signal" in m and "DataFrame" in m for m in f001_msgs)


def test_circular_dependency_resilience(tmp_path):
    """Circular imports between a.py and b.py should not trigger infinite loops or recursion crashes."""
    mod_a = tmp_path / "module_a.py"
    mod_b = tmp_path / "module_b.py"
    
    mod_a.write_text("""
from module_b import helper_b

def compute_a(df):
    return helper_b(df)
""", encoding="utf-8")

    mod_b.write_text("""
from module_a import compute_a

def helper_b(df):
    return df['close'].shift(-1)
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import LinearRegression
from module_a import compute_a

df = pd.DataFrame({'close': [1, 2, 3]})
sig = compute_a(df)
model = LinearRegression()
model.fit(sig, df['close'])
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    codes = [d['code'] for d in diags]
    assert 'F001' in codes


def test_import_aliases_and_subpackages(tmp_path):
    """Test aliased imports (`import feat as ft`, `from feat import make as custom_sig`)."""
    pkg_dir = tmp_path / "features"
    pkg_dir.mkdir()
    signals_py = pkg_dir / "signals.py"
    signals_py.write_text("""
def generate_alpha(df):
    return df['close'].shift(-1)
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import LinearRegression
import features.signals as sig_engine
from features.signals import generate_alpha as custom_alpha

df = pd.DataFrame({'close': [1, 2, 3]})
# Test both alias styles
s1 = sig_engine.generate_alpha(df)
s2 = custom_alpha(df)

model = LinearRegression()
model.fit(s1, df['close'])
model.fit(s2, df['close'])
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    f001_count = sum(1 for d in diags if d['code'] == 'F001')
    assert f001_count >= 2


def test_class_inheritance_resolution(tmp_path):
    """Child class inheriting parent class method retains dataflow and taint tracking."""
    base_py = tmp_path / "base_engine.py"
    base_py.write_text("""
class BaseEngine:
    def compute_signal(self, df):
        return df['close'].shift(-1)
""", encoding="utf-8")

    child_py = tmp_path / "child_engine.py"
    child_py.write_text("""
from base_engine import BaseEngine

class ChildEngine(BaseEngine):
    pass
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import Ridge
from child_engine import ChildEngine

df = pd.DataFrame({'close': [1, 2, 3]})
eng = ChildEngine()
sig = eng.compute_signal(df)

model = Ridge()
model.fit(sig, df['close'])
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    codes = [d['code'] for d in diags]
    assert 'F001' in codes


def test_multiple_instances_clean_vs_tainted_separation(tmp_path):
    """Verify multiple instances of the same class maintain independent taint state without false positives."""
    eng_py = tmp_path / "engine.py"
    eng_py.write_text("""
class FeatureTransformer:
    def __init__(self, data):
        self.data = data

    def transform(self):
        return self.data
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import Ridge
from engine import FeatureTransformer

clean_data = pd.DataFrame({'close': [1, 2, 3, 4]})
tainted_data = pd.DataFrame({'close': [1, 2, 3, 4]})
tainted_data['future'] = tainted_data['close'].shift(-1)

# Instance 1: Clean
eng_clean = FeatureTransformer(clean_data)
# Instance 2: Tainted
eng_tainted = FeatureTransformer(tainted_data)

clean_features = eng_clean.transform()
tainted_features = eng_tainted.transform()

model1 = Ridge()
model1.fit(clean_features, clean_data['close'])  # Clean! Zero diagnostics

model2 = Ridge()
model2.fit(tainted_features, clean_data['close']) # Tainted! F001
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    f001_diags = [d for d in diags if d['code'] == 'F001']
    assert len(f001_diags) == 1
    assert "tainted_features" in f001_diags[0]['message']


def test_mixed_clean_and_tainted_tuple_unpacking(tmp_path):
    """Mixed tuple return unpacking: clean element remains clean, tainted element is tagged."""
    helpers_py = tmp_path / "pipeline.py"
    helpers_py.write_text("""
import pandas as pd

def extract_features(df):
    clean_sig = df['close'] * 2
    future_sig = df['close'].shift(-1)
    return clean_sig, future_sig
""", encoding="utf-8")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import LinearRegression
from pipeline import extract_features

df = pd.DataFrame({'close': [10, 20, 30, 40]})
clean_feat, tainted_feat = extract_features(df)
y = df['close']

model = LinearRegression()
# 1. Clean feature must not trigger false positive:
model.fit(clean_feat, y)

# 2. Tainted feature must be flagged:
model.fit(tainted_feat, y)
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    f001_diags = [d for d in diags if d['code'] == 'F001']
    assert len(f001_diags) == 1
    assert "tainted_feat" in f001_diags[0]['message']


def test_persistent_artifact_lineage_parquet_boundary(tmp_path):
    """Tainted dataframe serialized to Parquet and deserialized downstream propagates persistent taint."""
    from pycheck.flow import TaintTracker
    TaintTracker.clear_artifacts()

    export_py = tmp_path / "export_features.py"
    export_py.write_text("""
import pandas as pd

df = pd.DataFrame({'close': [10, 20, 30, 40]})
df['future_lead'] = df['close'].shift(-1)
df.to_parquet("features.parquet")
""", encoding="utf-8")

    # Step 1: Scan export script. Verifies F001 persistence sink detection.
    diags1, _ = analyze_file(str(export_py))
    f001_export = [d for d in diags1 if d['code'] == 'F001']
    assert len(f001_export) >= 1
    assert any("features.parquet" in d['message'] for d in f001_export)

    # Step 2: Scan downstream training script reading from 'features.parquet'.
    train_py = tmp_path / "train_model.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import LinearRegression

features = pd.read_parquet("features.parquet")
y = pd.Series([1, 2, 3, 4])

model = LinearRegression()
model.fit(features, y)
""", encoding="utf-8")

    diags2, _ = analyze_file(str(train_py))
    f001_train = [d for d in diags2 if d['code'] == 'F001']
    assert len(f001_train) >= 1
    assert any("features.parquet" in d['message'] and "persisted" in d['message'] for d in f001_train)


def test_persistent_artifact_manifest_lineage(tmp_path):
    """Verify .pycheck_lineage.json manifest propagates artifact taint across independent execution boundaries."""
    from pycheck.flow import TaintTracker
    TaintTracker.clear_artifacts()

    manifest = tmp_path / ".pycheck_lineage.json"
    manifest.write_text("""
{
    "taints": {
        "alpha_factors.csv": "precomputed future lookahead in factor warehouse"
    }
}
""", encoding="utf-8")

    train_py = tmp_path / "train_factor_model.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import Ridge

df = pd.read_csv("alpha_factors.csv")
y = pd.Series([1, 2, 3])
model = Ridge()
model.fit(df, y)
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    f001_diags = [d for d in diags if d['code'] == 'F001']
    assert len(f001_diags) >= 1
    assert any("alpha_factors.csv" in d['message'] for d in f001_diags)


def test_cryptographic_lineage_seal_tamper_detection(tmp_path):
    """Verify that modifying an artifact out-of-band triggers L001 Lineage Seal Broken."""
    import hashlib
    from pycheck.flow import TaintTracker
    TaintTracker.clear_artifacts()

    # Step 1: Create legitimate parquet file and record its SHA-256 in manifest
    parquet_file = tmp_path / "dataset.parquet"
    parquet_file.write_bytes(b"ORIGINAL_DATASET_PAYLOAD_V1")
    orig_hash = hashlib.sha256(b"ORIGINAL_DATASET_PAYLOAD_V1").hexdigest()

    manifest = tmp_path / ".pycheck_lineage.json"
    manifest.write_text(f"""
{{
    "artifacts": {{
        "dataset.parquet": {{
            "sha256": "{orig_hash}",
            "taint": "future leak from upstream"
        }}
    }}
}}
""", encoding="utf-8")

    # Step 2: Tamper with dataset.parquet out-of-band!
    parquet_file.write_bytes(b"TAMPERED_OR_MODIFIED_DATASET_V2")

    train_py = tmp_path / "train.py"
    train_py.write_text("""
import pandas as pd
from sklearn.linear_model import Ridge

df = pd.read_parquet("dataset.parquet")
y = pd.Series([1, 2, 3])
model = Ridge()
model.fit(df, y)
""", encoding="utf-8")

    diags, _ = analyze_file(str(train_py))
    codes = [d['code'] for d in diags]
    assert 'L001' in codes
    l001_msgs = [d['message'] for d in diags if d['code'] == 'L001']
    assert any("Lineage seal broken" in m and "hash mismatch" in m for m in l001_msgs)

