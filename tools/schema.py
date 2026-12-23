import save,sys,os
B=os.path.expanduser("~/AppData/LocalLow/Nuverse/WorldApart/StorageV1/1.0/")
import glob
def slot(n): return glob.glob(B+"*/slots/"+n)[0]
def shape(o,path,out):
    if isinstance(o,dict):
        out.setdefault(path,'map')
        for k,v in o.items():
            import re; kk = ('*' if re.fullmatch(r'[0-9a-f-]{36}|\d+',k) else k) if isinstance(k,str) else '#'
            shape(v,path+'.'+kk,out)
    elif isinstance(o,list):
        out.setdefault(path,'list')
        for v in o[:200]: shape(v,path+'[]',out)
    else:
        t=type(o).__name__
        if path in out and out[path]!=t and out[path] not in('map','list'): out[path]=out[path]+'|'+t if t not in out[path] else out[path]
        else: out.setdefault(path,t)
a,b=sys.argv[1],sys.argv[2]
A={};Bs={}
ga=save.load(slot(a)+"/gameworld.msgpack");gb=save.load(slot(b)+"/gameworld.msgpack")
print('top keys old',len(ga),'new',len(gb))
shape(ga,'',A);shape(gb,'',Bs)
print("=== REMOVED");[print(' ',k,A[k]) for k in sorted(set(A)-set(Bs))]
print("=== ADDED");[print(' ',k,Bs[k]) for k in sorted(set(Bs)-set(A))]
print("=== TYPE CHANGED");[print(' ',k,A[k],'->',Bs[k]) for k in sorted(set(A)&set(Bs)) if A[k]!=Bs[k] and 'None' not in A[k]+Bs[k]]
