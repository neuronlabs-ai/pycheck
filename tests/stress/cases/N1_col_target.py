# id: N1_col_target
# kind: clean
# expect: NONE
# accept: 
# allow: 
# xfail: 
# desc: df['target'] = shift(-1) creates a target column

df['target'] = (df['close'].shift(-1) > df['close']).astype(int)
