#!/usr/bin/env python3
"""Pure Python ECDSA on secp256k1."""
import hashlib,secrets,sys
P=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
Gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
Gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
def inv(a,m):
    if a<0: a=m+a
    g,x=m,0; g1,x1=a,1
    while g1:
        q=g//g1; g,g1=g1,g-q*g1; x,x1=x1,x-q*x1
    return x%m
def add(p,q):
    if p is None: return q
    if q is None: return p
    if p[0]==q[0]:
        if p[1]!=q[1]: return None
        l=(3*p[0]*p[0]*inv(2*p[1],P))%P
    else: l=((q[1]-p[1])*inv(q[0]-p[0],P))%P
    x=(l*l-p[0]-q[0])%P; y=(l*(p[0]-x)-p[1])%P
    return (x,y)
def mul(k,p):
    r=None
    while k:
        if k&1: r=add(r,p)
        p=add(p,p); k>>=1
    return r
def sign(msg,priv):
    z=int(hashlib.sha256(msg).hexdigest(),16)
    while True:
        k=secrets.randbelow(N-1)+1
        r=mul(k,(Gx,Gy))[0]%N
        if r==0: continue
        s=(inv(k,N)*(z+r*priv))%N
        if s: return (r,s)
def verify(msg,sig,pub):
    r,s=sig; z=int(hashlib.sha256(msg).hexdigest(),16)
    w=inv(s,N); u1=(z*w)%N; u2=(r*w)%N
    pt=add(mul(u1,(Gx,Gy)),mul(u2,pub))
    return pt is not None and pt[0]%N==r
if __name__=="__main__":
    priv=secrets.randbelow(N-1)+1; pub=mul(priv,(Gx,Gy))
    msg=b"Hello ECDSA!"
    sig=sign(msg,priv)
    assert verify(msg,sig,pub); assert not verify(b"tampered",sig,pub)
    print(f"ECDSA secp256k1 OK\nPriv: {priv:064x}\nPub: ({pub[0]:064x}, {pub[1]:064x})\nSig: (r={sig[0]:064x}, s={sig[1]:064x})")
