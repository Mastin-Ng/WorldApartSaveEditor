import sys, msgpack, hmac, hashlib
from Crypto.Cipher import AES
EK=bytes.fromhex("eb972713304f73f1d06ff79304dc0048939a957250689a6937de9d1b60c77b9b")
AK=bytes.fromhex("67d92255f828454fb0176fc3262c47d56c77b070af57ae9f06b374ca883e10bd")
def load(p):
    d=open(p,'rb').read()
    if d[:4]!=b'A1SV': return msgpack.unpackb(d,raw=False,strict_map_key=False)
    assert hmac.compare_digest(hmac.new(AK,d[:-32],hashlib.sha256).digest(),d[-32:]),"HMAC"
    pt=AES.new(EK,AES.MODE_CBC,d[6:22]).decrypt(d[22:-32]); pt=pt[:-pt[-1]]
    return msgpack.unpackb(pt,raw=False,strict_map_key=False)
