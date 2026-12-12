import time
import hashlib
import random

#Domain parameters
p=0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f
n=0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141
gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798 
gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

# y^2=x^3+ax+b
a=0
b=7

# input : x,y
# output : ax+by =gcd(a,b) => x,y, gcd(a,b)
def ext_gcd(x,y):
    g=1
    tx = x
    ty = y
    while tx&1==0 and ty&1==0:
        tx = tx>>1
        ty = ty>>1
        g = g<<1
    u= tx
    v= ty
    A=1
    B=0
    C=0
    D=1
    flag=0
    while flag==0:#step 4
        while u&1==0:
            u= u>>1
            if A&1==0 and B&1==0:
                A=A>>1
                B=B>>1
            else:
                A=(A+ty)>>1
                B=(B-tx)>>1
        #step 5
        while v&1==0:
            v=v>>1
            if C&1==0 and D&1==0:
                C=C>>1
                D=D>>1
            else:
                C=(C+ty)>>1
                D=(D-tx)>>1
        #step 6
        if u>=v:
            u= u-v
            A=A-C
            B=B-D
        else:
            v= v-u
            C=C-A
            D=D-B
        #step 7
        if u==0:
            a=C
            b=D
            flag=1
        else:
            flag=0
    return a, b, g*v

# modular inverse
# input : x, q
# output : x^-1 mod q
# step 1 : a*x+b*q = gv=1
# step 2 = a = x^-1 mod q

def mod_inv(x,q):
    xinv, _, _ = ext_gcd(x,q)
    return xinv

# chk ==1 > 잘됨
# else : 안됨
def chk_inv(x,q):
    xinv = mod_inv(x,q)
    chk = (x*xinv)%q
    return chk



# 1 : 타원곡선 위의 점
# 0 : 아님
def is_oncurve(px,py,q):
    t0 = ((px**3)+a*px+b)%q
    t1 = (py**2)%q
    if t0==t1:
        return 1
    else:
        return 0

def pt_add(xp, yp, xq, yq):
    xinv = xp-xq
    xinv = mod_inv(xinv, p)
    L = (yp-yq)*xinv
    L = L%p

    xr = (L**2)-xp-xq
    xr = xr%p

    yr = (L*(xp-xr)-yp)%p
    return xr, yr

def pt_dbl(xp, yp):
    xinv = (yp+yp)%p
    xinv = mod_inv(xinv, p)
    L= (3*(xp**2))*xinv
    L = L%p

    xr = (L**2)-xp-xp
    xr = xr%p

    yr = L*(xp-xr)-yp
    yr = yr%p
    return xr, yr



# x/z,y/z
# x:y:z
def pt_dbl_proj(x,y,z):
    rx = 2*x*y*z*(9*(x**3)-8*(y**2)*z)
    rx = rx%p

    ry = -27*(x**6)+36*(x**3)*(y**2)*z-8*(y**4)*(z**2)
    ry = ry%p

    rz = 8*(y**3)*(z**3)
    rz = rz%p

    return rx, ry, rz #rx/rz, ry/rz

def pt_add_proj(X,Y,Z, x,y,z):

    oX = (Z*x - X*z)*(-((Z*x)**3 - X*((Z*x)**2)*z - (Z**3)*(y**2)*z - (X**2)*Z*x*(z**2) + 2*Y*(Z**2)*y*(z**2) + (X*z)**3 - (Y**2)*Z*(z**3)))
    oY = ((Z**4)*(x**3)*y - 2*Y*(Z**3)*(x**3)*z - (Z**4)*(y**3)*z + 3*X*Y*(Z**2)*(x**2)*(z**2) - 3*(X**2)*(Z**2)*x*y*(z**2) + 3*Y*(Z**3)*(y**2)*(z**2) + 2*(X**3)*Z*y*(z**3) - 3*(Y**2)*(Z**2)*y*(z**3) - (X**3)*Y*(z**4) + (Y**3)*Z*(z**4))
    oZ = ((Z*x - X*z)**3*Z*z)

    oX=oX%p
    oY=oY%p
    oZ=oZ%p

    return oX, oY, oZ
#[k]P 
# P(X/Z, Y/Z)
def kmul(k,X,Y,Z):
    lenk = k.bit_length()
    tx = X
    ty = Y
    tz = Z
    pt = 1<<(lenk-2)
    while pt!=0:
        chk = k&pt
        tx, ty, tz = pt_dbl_proj(tx,ty,tz)
        if chk!=0:
            tx,ty,tz = pt_add_proj(tx,ty,tz, X,Y,Z)
        pt=pt>>1

    return tx, ty, tz        



#import hashlib
#msg ='abc' #a=0x61 b=0x62 c=0x63 > 616263
#emsg = msg.encode()
#mdigest = hashlib.sha256(emsg).hexdigest()
#print(mdigest)

def ecdsa_keygen(): 
    d=random.randrange(1,n)
    x,y,z = kmul(d,gx,gy,1)
    # X=x*z^-1 Y=y*z^-1
    zinv = mod_inv(z,p)
    qx = (x*zinv)%p
    qy = (y*zinv)%p

    return d, qx, qy



def ecdsa_siggen(m,d):
    #step 1 : e=H(m)
    e = bytes.fromhex(m)
    e = hashlib.sha256(e).digest()
    e = int.from_bytes(e,byteorder='big')
    #e = m.encode()
    #e = hashlib.sha256(e).hexdigest()
    #e = int(e,16)
    #step 2 : 1<=k<=n-1 k
    k = random.randrange(1, n)
    x,y,z = kmul(k,gx,gy,1)
    zinv = mod_inv(z,p)
    x = (x*zinv)%p
    r = x%n
    kinv = mod_inv(k,n)
    s=kinv*(e+r*d)
    s=s%n
    return r, s



# 0:reject 1: accept
def ecdsa_sigver(m, r,s,qx,qy):
    if r>=n or s>=n:
        return 0
    e = m.encode()
    e = hashlib.sha256(e).hexdigest()
    e = int(e,16)

    #step 3
    #u1 = es^-1 mod n
    #u2 = rs^-1 mod n
    sinv = mod_inv(s,n)
    u1 = (e*sinv)%n
    u2 = (r*sinv)%n

    #step 4 u1G + u2Q
    u1x,u1y,u1z = kmul(u1,gx,gy,1)
    u2x,u2y,u2z = kmul(u2,qx,qy,1)

    x,y,z = pt_add_proj(u1x,u1y,u1z,u2x,u2y,u2z)
    zinv = mod_inv(z,p)
    x = (x*zinv)%p
    chk = x%n
    if chk ==r:
        return 1
    else:
        return 0

