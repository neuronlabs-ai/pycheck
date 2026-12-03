# id: N0_readme_headline
# kind: clean
# expect: NONE
# accept: 
# allow: 
# xfail: 
# desc: Conventional target column construction is allowed on its own

df['target'] = df['close'].shift(-1)
