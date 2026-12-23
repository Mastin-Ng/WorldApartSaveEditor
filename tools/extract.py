import sys, os, UnityPy
src, out = sys.argv[1], sys.argv[2]
data = open(src,'rb').read()
assert data[:8]==b'A1BNDLHP', data[:8]
hs = int.from_bytes(data[12:16],'little')
env = UnityPy.load(data[hs:])
n=0
for obj in env.objects:
    if obj.type.name=='TextAsset':
        d=obj.read()
        name=d.m_Name
        raw=d.m_Script
        if isinstance(raw,str): raw=raw.encode('utf-8','surrogateescape')
        open(os.path.join(out,name+('.json' if raw[:1] in (b'[',b'{') else '.bytes')),'wb').write(raw); n+=1
print(n,'files')
