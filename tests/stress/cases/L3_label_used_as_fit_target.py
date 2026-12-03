# id: L3_label_used_as_fit_target
# kind: clean
# expect: NONE
# accept: 
# allow: 
# xfail:
# desc: shifted target column only reaches fit() as y

df['target'] = df['close'].shift(-1)
X = df[['lag1', 'lag2']]
model.fit(X, df['target'])
