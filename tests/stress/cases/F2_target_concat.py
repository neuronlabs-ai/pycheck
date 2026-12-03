# id: F2_target_concat
# kind: leak
# expect: F001
# accept:
# allow: 
# xfail: 
# desc: pd.concat([X, target]) -> fit

import pandas as pd

df['target'] = df['close'].shift(-1)
X = pd.concat([X, df[['target']]], axis=1)
model.fit(X, y)
