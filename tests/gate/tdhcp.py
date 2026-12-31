# DHCP of rmc-gate, seen from a client on wlan0's other end: tdhcp.py (in the client's namespace)
import socket,struct,sys,time,random
I='c0'; s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)); s.bind((I,0))
def csum(b):
    b+=b'\0'*(len(b)&1); t=sum(struct.unpack('!%dH'%(len(b)//2),b))
    while t>>16: t=(t&65535)+(t>>16)
    return ~t&65535
def ask(mac,typ,opts=b'',ci='0.0.0.0',wait=2,answer=None,bc=False):
    xid=random.randbytes(4); q=b'\1\1\6\0'+xid+b'\0\0'+(b'\x80\0' if bc else b'\0\0')+socket.inet_aton(ci)+b'\0'*12+mac+b'\0'*202+b'\x63\x82\x53\x63\x35\1'+bytes([typ])+opts+b'\xff'
    src=socket.inet_aton(ci); u=struct.pack('!4H',68,67,8+len(q),0)+q
    ip=struct.pack('!BBHHHBBH4s4s',0x45,0,20+len(u),1,0,64,17,0,src,b'\xff'*4); ip=ip[:10]+struct.pack('!H',csum(ip))+ip[12:]
    s.send(b'\xff'*6+mac+b'\x08\0'+ip+u); end=time.time()+wait
    while time.time()<end:
        s.settimeout(max(.01,end-time.time()))
        try: f=s.recv(2000)
        except TimeoutError: return None
        if f[12:14]==b'\x08\x06' and f[20:22]==b'\0\1' and answer and f[38:42]==answer[0]:
            s.send(f[6:12]+answer[1]+b'\x08\x06\0\1\x08\0\6\4\0\2'+answer[1]+answer[0]+f[22:28]+f[28:32]+b'\0'*18); print('  answered a probe')
        if f[12:14]==b'\x08\0' and f[23]==17 and f[34:38]==b'\0\x43\0\x44' and f[46:50]==xid:
            o={}; i=42+240
            while i<len(f) and f[i]!=255:
                if f[i]==0: i+=1; continue
                o[f[i]]=f[i+2:i+2+f[i+1]]; i+=2+f[i+1]
            return o[53][0],socket.inet_ntoa(f[58:62]),{k:v.hex() for k,v in o.items()}
    return None
def ip(o,a): return bytes([o,4])+socket.inet_aton(a)
bad=0
def ok(what,c,x=''):
    global bad
    print(('ok   ' if c else 'FAIL ')+what,x); bad|=not c
M=[bytes([2,0,0,0,1,i]) for i in range(40)]; L='192.168.77.1'
if len(sys.argv)>1:                            # after a restart without the file
    a=sys.argv[1]; r=ask(M[1],3,ip(50,a)); ok('goes on with its address',r and r[:2]==(5,a),r and r[:2])
    r=ask(M[2],3,ip(50,'10.0.0.9')); ok('refuses a foreign one',r and r[0]==6,r and r[:2]); sys.exit(bad)
t=time.time(); r=ask(M[1],1); ok('offer after the probe',r and r[0]==2 and .3<time.time()-t<1,(r,round(time.time()-t,2))); a=r[1]
ok('options',r[2][1]=='ffffff00' and r[2][3]=='c0a84d01' and r[2][6]=='c0a84d01' and r[2][54]=='c0a84d01' and r[2][51]=='00000e10' and r[2][28]=='c0a84dff')
r=ask(M[1],3,ip(50,a)+ip(54,L)+b'\x0c\x06Ph;one'); ok('ack',r and r[:2]==(5,a),r and r[:2])
t=time.time(); r=ask(M[1],1); ok('same again, at once',r and r[1]==a and time.time()-t<.2,r and r[:2])
r=ask(M[1],3,b'',ci=a,answer=(socket.inet_aton(a),M[1])); ok('renewed',r and r[:2]==(5,a),r and r[:2])
r=ask(M[2],3,ip(50,a)); ok('not somebody else\'s',r is None or r[0]==6,r and r[:2])
r=ask(M[3],1,ip(50,a)); ok('wants a taken one',r and r[1]!=a,r and r[:2]); b=r[1]
r=ask(M[3],3,ip(50,b)+ip(54,'192.168.77.99')); ok('another server: silent',r is None)
r=ask(M[4],1,ip(50,'192.168.77.60'),answer=(socket.inet_aton('192.168.77.60'),b'\2\0\0\0\2\x60')); ok('used by a stranger',r and r[1]!='192.168.77.60',r and r[:2])
r=ask(M[5],1,ip(50,'192.168.77.60')); ok('and kept free',r and r[1]!='192.168.77.60',r and r[:2])
r=ask(M[6],1); d=r[1]; ask(M[6],3,ip(50,d)+ip(54,L)); ask(M[6],4,ip(50,d)+ip(54,L),wait=.1); r=ask(M[6],1); ok('declined',r and r[1]!=d,(d,r and r[1]))
r=ask(M[7],8,ci='192.168.77.9',answer=(socket.inet_aton('192.168.77.9'),M[7])); ok('inform',r and r[0]==5 and 51 not in r[2] and r[1]=='0.0.0.0',r and r[:2])
for x in (b'',b'\x35',b'\x32\xff\1',b'\0'*300): ask(M[8],3,x,wait=.05)
got=set()
for i in range(10,40):
    r=ask(M[i],1)
    if r: got.add(r[1]); ask(M[i],3,ip(50,r[1])+ip(54,L))
ok('others, each its own',len(got)>=12,len(got)); ask(M[1],3,b'',ci=a); time.sleep(2.2); print(a); sys.exit(bad)
