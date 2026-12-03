# id: B2
# kind: leak
# expect: T001
# accept: 
# allow: 
# xfail: 
# desc: shift(periods=-1) keyword into a feature column

df['future_feature'] = df['close'].shift(periods=-1)
