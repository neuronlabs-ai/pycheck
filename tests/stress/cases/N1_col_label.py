# id: N1_col_label
# kind: clean
# expect: NONE
# accept: 
# allow: 
# xfail: 
# desc: df['label'] = shift(-1) creates a label column

df['label'] = df['close'].shift(-1)
