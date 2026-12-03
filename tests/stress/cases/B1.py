# id: B1
# kind: leak
# expect: T001
# accept: 
# allow: 
# xfail: 
# desc: shift offset via variable into a feature column

k = -1
df['future_feature'] = df['close'].shift(k)
