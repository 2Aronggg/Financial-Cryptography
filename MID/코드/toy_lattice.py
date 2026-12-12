
import random

n=200
m=256
q=2048 #2^11
modq=0x7ff #111 111 111
p=512
l=128
hr=140

CDF_TAB =[79, 228, 340, 426, 475, 497, 505, 510, 511]

def gen_zeromat(nrow,ncol):
    M=[0]*(nrow*ncol)
    return M


def mat_add(X,Y):
    Z=[]
    for i in range(len(X)):
        Z.append((X[i]+Y[i])&modq)
    return Z

def mat_sub(X,Y):
    Z=[]
    for i in range(len(X)):
        Z.append((X[i]-Y[i])&modq)
    return Z

def mat_mul(X,Y,rowX,colX,colY): # Z rowX x colY
    Z=gen_zeromat(rowX,colY)
    for i in range(rowX):
        for j in range(colY):
            for k in range(colX):
                Z[i*colY+j]=(Z[i*colY+j]+(X[i*colX+k]*Y[k*colY+j]))&modq #여기도 3주차에는 modq 안하다가 4주차에 Z~&modq로 
    return Z

def mat_trans(A,rowA,colA):
    M=[0]*(rowA*colA)
    for i in range(rowA):
        for j in range(colA):
            M[j*rowA+i]=A[i*colA+j]
    return M

def GaussSampler(r): # r 16 비트 r : rnd
    s=0
    sign=r&1
    rtmp=r>>1
    for i in range(len(CDF_TAB)):
        s=s+(((CDF_TAB[i]-rtmp)&0xffff)>>15)
    s=s*(-1)**sign
    return s

def gen_rand_mat(nrow,ncol):
    M=[0]*(nrow*ncol)
    for i in range(nrow*ncol):
        M[i]=random.randrange(0,q)
    return M

def gen_secret_mat(nrow,ncol):
    M=[0]*(nrow*ncol)
    for i in range(nrow*ncol):
        a=random.randrange(0,4)
        ah=(a>>1)&1
        al=(a&1)
        M[i]=ah^al
        if ah==1 and M[i]==1:
            M[i]=-M[i]
    return M 

def gen_error_mat(nrow,ncol):
    M=[0]*(nrow*ncol)
    for i in range(nrow*ncol):
        a=random.randrange(0,1024)
        M[i]=GaussSampler(a)
    return M

def gen_hwt(m,h):
    r=[0]*m
    idx=[]
    cnt=0
    while cnt!=h:
        nidx=random.randrange(0,m)
        if nidx in idx:
            continue
        else:
            idx.append(nidx)
            r[nidx]=random.randrange(0,2)
            if r[nidx]==0:
                r[nidx]=-1
            cnt=cnt+1
    return r

def pack_n(A,n):
    mask=1<<(n)
    mask=mask-1
    ret=0
    for i in A:
        ret=ret^(i&mask)
        ret=ret<<n
    ret=ret>>n
    return ret

def unpack_n(a,m,k,n):
    A=[0]*(m*k)
    cnt=m*k-1
    tmpa=a
    mask=1<<(n)
    mask=mask-1
    while cnt>=0:
        A[cnt]=tmpa&mask
        tmpa = tmpa >>n
        cnt=cnt-1
    
    if n==2:
        for i in range(len(A)):
            if A[i]==0x3:
                A[i]=-1
    return A


def keygen():
    A=gen_rand_mat(m,n)
    S=gen_secret_mat(n,l)
    E=gen_error_mat(m,l)

    B=mat_mul(A,S,m,n,l) #B=AS
    for i in range(len(B)):
        B[i]=-B[i]
    B=mat_add(B,E)

    a=pack_n(A,11)
    b=pack_n(B,11)
    sk=pack_n(S,2)

    pk=a<<(m*l*11)
    pk=pk^b


    return pk, sk


def enc(pk,M):
    B=unpack_n(pk,m,l,11)
    tmp=pk>>(m*l*11)
    A=unpack_n(tmp,m,n,11)
    r=gen_hwt(m,hr)

    At=mat_trans(A,m,n)
    c1=mat_mul(At,r,n,m,1)

    for i in range(len(c1)):
        c1[i]=(c1[i]+2)>>2

    Bt=mat_trans(B,m,l)
    Btr=mat_mul(Bt,r,l,m,1)

    Mp=[0]*l
    for i in range(l):
        Mp[i]=M[i]<<10

    c2=mat_add(Mp,Btr)

    for i in range(len(c2)):
        c2[i]=(c2[i]+2)>>2

    return c1,c2

def dec(sk,c1,c2):
    S=unpack_n(sk,n,l,2)
    St=mat_trans(S,n,l)
    Msg=mat_mul(St,c1,l,n,1)

    for i in range(len(Msg)):
        Msg[i]=Msg[i]+c2[i]

    for i in range(len(Msg)):
        Msg[i]=((Msg[i]+128)>>8)&1

    return Msg

#test
#Generate random message
Msg=[0]*l
for i in range(l):
    Msg[i]=random.randrange(0,2)

pk,sk=keygen()
c1,c2=enc(pk,Msg)
Mp=dec(sk,c1,c2)

#결과확인: True-맞게 구현, False-오류
print("check?: ", Msg==Mp)