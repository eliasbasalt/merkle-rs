# An independent implementation of the tree and verifier in plain Python, used to check that
# test-vectors.json describes the scheme the README documents, not just what the Rust code does.
# Run with `python3 scripts/check_vectors.py test-vectors.json`.

import json, hashlib, struct, sys
H=lambda *p: hashlib.sha256(b"".join(p)).digest()
def root(leaves):
    lvl=[H(b"\0",l.encode()) for l in leaves]
    while len(lvl)>1:
        lvl=[H(b"\1",lvl[i],lvl[i+1]) if i+1<len(lvl) else lvl[i] for i in range(0,len(lvl),2)]
    return H(b"\2",struct.pack("<Q",len(leaves)),lvl[0])
def verify(r,leaf,proof):
    idx,n=struct.unpack("<QQ",proof[:16]); sib=[proof[16+32*k:48+32*k] for k in range((len(proof)-16)//32)]
    h=H(b"\0",leaf.encode()); w=n; it=iter(sib)
    while w>1:
        if idx%2: h=H(b"\1",next(it),h)
        elif idx+1<w: h=H(b"\1",h,next(it))
        idx//=2; w=(w+1)//2
    return H(b"\2",struct.pack("<Q",n),h)==r
v=json.load(open(sys.argv[1]))
ok=0
for case in v:
    r=bytes.fromhex(case["root"]); assert root(case["leaves"])==r
    for i,p in enumerate(case["proofs"]):
        assert verify(r,case["leaves"][i],bytes.fromhex(p)); ok+=1
print(f"all {len(v)} roots match and all {ok} proofs verify")
