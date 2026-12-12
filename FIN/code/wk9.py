import FIN.code.ecdsa as ecdsa
import hashlib
import binascii
b58 ="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

def base58(n):
    ret =""
    tmp = n
    while tmp>0:
        idx = tmp%58
        ret = ret + b58[idx]
        tmp = tmp//58
    #reverse order
    enc = ret[::-1]  #ret를 반전시키는 것
    return enc
print(base58(12548))

def base58_to_dec(ret):
    n = 0
    for i in ret:
        idx = b58.find(i)
        n = n + idx 
        n = n*58
    n = n//58
    return n

def wif_format(d):
    dhex = hex(d)
    dhex = dhex[2:] #0x 제거
    prefix = 'ef'+dhex
    prefix = binascii.unhexlify(prefix)
    suffix = binascii.unhexlify('01')
    checksum = hashlib.sha256(hashlib.sha256(prefix).digest()).digest()
    checksum = checksum[:4] # ef ㅣ 개인키 ㅣ 01 ㅣ 체크섬
    wif = prefix + suffix + checksum
    wif = int.from_bytes(wif, 'big')
    return base58(wif)

#Qx, Qy = decimal
def form_length(Qx, Qy):
    hqx = hex(Qx)[2:] #0x 제거
    hqy = hex(Qy)[2:] #0x 제거

    while len(hqx)!=64:
        hqx = '0'+hqx
    while len(hqy)!=64:
        hqy = '0'+hqy

    return hqx+hqy


def wallet_address(Qx, Qy):
    qxqy = form_length(Qx, Qy)
    pub = '04' + qxqy

    pub = binascii.unhexlify(pub)
    pub = hashlib.sha256(pub).digest()

    x=''
    x=hashlib.new('ripemd160', pub).digest()

    pub = binascii.unhexlify('6f') + x

    checksum = hashlib.sha256(hashlib.sha256(pub).digest()).digest()
    checksum = checksum[:4]

    pub = pub + checksum
    pub = int.from_bytes(pub, 'big')
    return base58(pub)

n = 12548
ret = base58(n)
print("ret?:", ret)
np = base58_to_dec(ret)
print("np:", np)

d, Qx, Qy = ecdsa.ecdsa_keygen()
print("private key:",d) #난수값이라서 답이 달라짐 
print("Qx:", Qx)
print("Qy:", Qy)

d_wif = wif_format(d)
print("wallet import format:", d_wif)

print("Qx:", hex(Qx))
print("Qy:", hex(Qy))
qxqy = form_length(Qx, Qy)
print("qxqy:", qxqy)

wadd = wallet_address(Qx, Qy)
print("wadd:", wadd)