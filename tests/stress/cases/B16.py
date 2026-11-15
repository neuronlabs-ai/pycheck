# id: B16
# kind: leak
# expect: F002
# accept: F001
# allow: 
# xfail: 
# desc: misleading names: test data named X_train, fit on it

X_train = df[df['date'] > cutoff]
scaler.fit_transform(X_train)
