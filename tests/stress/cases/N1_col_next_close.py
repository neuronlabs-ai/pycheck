# id: N1_col_next_close
# kind: clean
# expect: NONE
# accept: 
# allow: 
# xfail: 
# desc: df['next_close'] = shift(-1) creates a target column

df['next_close'] = df['close'].shift(-1)
