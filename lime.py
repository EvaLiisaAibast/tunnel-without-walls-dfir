import struct,os
class Lime:
    def __init__(self,path):
        self.f=open(path,'rb'); self.segs=[]
        off=0; size=os.path.getsize(path)
        while off<size:
            self.f.seek(off); h=self.f.read(32)
            if len(h)<32: break
            magic,ver,s,e,r=struct.unpack('<IIQQQ',h)
            if magic!=0x4C694D45: break
            n=e-s+1
            self.segs.append((s,e,off+32,n))
            off+=32+n
        self.segs.sort()
    def read(self,addr,n):
        out=b''
        for s,e,fo,ln in self.segs:
            if addr< s or addr>= e+1: continue
            take=min(n,e+1-addr)
            self.f.seek(fo+(addr-s)); out+=self.f.read(take)
            addr+=take; n-=take
            if n<=0: break
        return out
if __name__=='__main__':
    l=Lime('memdump.mem')
    print('segments:',[(hex(s),hex(e)) for s,e,_,_ in l.segs])
