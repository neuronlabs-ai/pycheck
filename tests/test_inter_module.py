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

