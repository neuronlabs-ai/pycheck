# id: A1
# kind: leak
# expect: T001
# accept: 
# allow: 
# xfail: 
# desc: literal negative shift into a feature column

df['future_feature'] = df['close'].shift(-1)
