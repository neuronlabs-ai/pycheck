# id: N1_col_y
# kind: clean
# expect: NONE
# accept: 
# allow: 
# xfail: 
# desc: df['y'] = shift(-1) creates a target column

df['y'] = df['close'].shift(-1)
