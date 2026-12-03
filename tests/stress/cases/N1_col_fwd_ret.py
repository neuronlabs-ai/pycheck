# id: N1_col_fwd_ret
# kind: clean
# expect: NONE
# accept: 
# allow: 
# xfail: 
# desc: df['fwd_ret'] = shift(-1) creates a forward-return target

df['fwd_ret'] = df['close'].shift(-1)
