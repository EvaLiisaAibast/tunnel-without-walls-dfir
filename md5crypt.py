import hashlib
B64='./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
def b64encode(data):
    out=''
    i=0
    while i<len(data):
        c1=data[i]; c2=data[i+1] if i+1<len(data) else 0; c3=data[i+2] if i+2<len(data) else 0
        out+=B64[c1&0x3f]+B64[((c1>>6)|(c2<<2))&0x3f]+B64[((c2>>4)|(c3<<4))&0x3f]+B64[(c3>>2)&0x3f]
        i+=3
    return out.encode()
def md5crypt(password,salt):
    pw=password.encode() if isinstance(password,str) else password
    s=(salt.encode() if isinstance(salt,str) else salt)[:8]
    ctx=hashlib.md5(pw+b'$1$'+s)
    ctx2=hashlib.md5(pw+s+pw).digest()
    for i in range(len(pw)):
        ctx.update(ctx2[i%16:i%16+1])
    i=len(pw)
    while i:
        ctx.update(b'\x00' if (i&1) else pw[:1])
        i>>=1
    final=ctx.digest()
    for i in range(1000):
        ctx=hashlib.md5()
        if i&1: ctx.update(pw)
        else: ctx.update(final)
        if i%3: ctx.update(s)
        if i%7: ctx.update(pw)
        ctx.update(final if (i&1) else pw)
        final=ctx.digest()
    reorder=bytes([final[0],final[6],final[12],final[1],final[7],final[13],final[2],final[8],final[14],final[3],final[9],final[15],final[4],final[10],final[5],final[11]])
    return b'$1$'+s+b'$'+b64encode(reorder)
if __name__=='__main__':
    print(md5crypt('test','jm').decode())
