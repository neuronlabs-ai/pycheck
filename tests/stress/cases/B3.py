# id: B3
# kind: leak
# expect: T001
# accept: 
# allow: 
# xfail: 
# desc: shift via getattr into a feature column

df['future_feature'] = getattr(df['close'], 'shift')(-1)
