import ecdsa
import hashlib
import binascii
import datetime

b58="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
#myval = "n2ozAmaunMGwPDjtxmZsyxDRjYAJqmZ6Dk"
#private key d: 109571271742196852157043642360007432639082897844811007358750402933769295958721
#public key Q=[d]G x: 77197238061098544713095178033944856249489120507724894660216190555435469848567
#public key Q=[d]G y: 90897469721242561691737286357856802323865939346454582570967698915948598694403
d=109571271742196852157043642360007432639082897844811007358750402933769295958721
qx=77197238061098544713095178033944856249489120507724894660216190555435469848567
qy=90897469721242561691737286357856802323865939346454582570967698915948598694403
myval = "mfjwvG7o8ModXtSC1N1AFa7Q9sc15hhEBQ"
txin=[['af76a8c5f315d20024166c28bdd48aed17e04c6fca330f6698e45e9f1736a755',0],['4d89764cf5490ac5023cb55cd2a0ecbfd238a216de62f4fd49154253f1a75092',2]]
txout=[[0.03664619,"mt6URnuGsPZxDAPYLEBypA4BBbZ36cH9yv"],[0.0172902,"mvqjQUERnKZbH9knpka5HEsQ9eraQrEQQa"]]

# 입력: 정수-> 지정된 바이트 길이 little endian
def dec_to_lestr(n, outlen):
    return n.to_bytes(outlen,'little').hex()

# hex byte string -> byte order little endian
def hex_to_little(h):
    return bytes.fromhex(h)[::-1].hex()

# base58 ->int
def base58_to_int(n):
    ret = 0
    for i in n:
        ret = ret+b58.find(i)
        ret = ret*58
    ret = ret//58
    return int(ret)

def int_to_hex32(n):
    return format(n,'064x')

def gen_txid(txin,txout,d,qx,qy,myval):
    #Input field
    # ver(4byte)|input count(1byte)|     |
    head = dec_to_lestr(1,4)
    head += dec_to_lestr(len(txin),1)

    #outputfield
    #outputcnt| val|sl|spubk|locktime
    outputhead = dec_to_lestr(len(txout),1)
    for i in range(0, len(txout)):

        tmpval = int(txout[i][0]*(10**8)) #bit->satoshi
        tmpval = dec_to_lestr(tmpval,8)

        spk = hex(base58_to_int(txout[i][1]))[2:]
        spk = spk[2:len(spk)-8]
        spk ='76a914'+spk+'88ac'

        tmpval=tmpval+'19'+spk


        outputhead=outputhead+tmpval

    outputhead=outputhead+'00000000'

    intmp=[]
    sigtmp=[]
    for i in range(0, len(txin)):
        tmpin = hex_to_little(txin[i][0])
        tmpin = tmpin + dec_to_lestr(txin[i][1],4)
        intmp.append(tmpin)

    #서명시작...
    #--head-------|---intmp[j]---------------|
    #ver|input cnt|previous output|outputindex|00|ffffffff
    spk = hex(base58_to_int(myval))[2:]
    spk = spk[2:len(spk)-8]
    spk ='76a914'+spk+'88ac'

    for i in range(len(intmp)):
        tmp = head
        for j in range(0, i):
            tmp = tmp + intmp[j]+'00'+'ffffffff'

        #i번째
        tmp = tmp+intmp[i]+'19'+spk+'ffffffff'

        for j in range(i+1, len(intmp)):
            tmp = tmp +intmp[j]+'00'+'ffffffff'

        tmp = tmp+outputhead+'01000000'
        #print("tmp:",tmp)
        #sign
        r,s = ecdsa.ecdsa_siggen(tmp,d)

        r = hex(r)[2:]
        s = hex(s)[2:]


        # script sign/ p. 30
        # siglen | seq|sciplen|tag-sigrlen-r|tag-sigslen-s|hash|pklen|pk
        script = '02'+dec_to_lestr((len(r)>>1),1)+r+'02'+dec_to_lestr((len(s)>>1),1)+s
        
        #script=scriplen|tag-siglen-r|tag-siglen-s
        script = dec_to_lestr((len(script)>>1),1)+script
        script = '30'+script+'01' #->길이 = siglen
        # siglen | seq|sciplen|tag-sigrlen-r|tag-sigslen-s|hash
        script = dec_to_lestr((len(script)>>1),1)+script
        pkey = '04'+int_to_hex32(qx)+int_to_hex32(qy)
        plen = len(pkey)>>1

        script = script + dec_to_lestr(plen,1)+pkey
        sigtmp.append(script)
    #print(sigtmp)
    #total
    tmp = head
    for i in range(len(intmp)):
        tmp = tmp+intmp[i]+dec_to_lestr(len(sigtmp[i])>>1,1)+sigtmp[i]+'ffffffff'
    tmp = tmp+outputhead+'01000000'
    print(tmp)
    #txid '020000000000'
    tmp = bytes.fromhex(tmp)
    tmp = hashlib.sha256(tmp).digest()
    txid = hashlib.sha256(tmp).digest()
    return txid.hex()



print(gen_txid(txin,txout,d,qx,qy,myval))



txid=['af76a8c5f315d20024166c28bdd48aed17e04c6fca330f6698e45e9f1736a755','4d89764cf5490ac5023cb55cd2a0ecbfd238a216de62f4fd49154253f1a75092']

def merkle_tree(txids):

    level = [bytes.fromhex(txid)[::-1] for txid in txids]

    while len(level) >1:
        if len(level)&1==1:
            level.append(level[-1])

        new_level=[]
        for i in range(0, len(level),2):
            data = level[i]+level[i+1]

            h = hashlib.sha256(data).digest()
            h = hashlib.sha256(h).digest()
            new_level.append(h)

        level = new_level

    return level[0][::-1].hex()

print(merkle_tree(txid))

testheader = '0200000035ab154183570282ce9afc0b494c9fc6a3cfea05aa8c1add2ecc56490000000038ba3d78e4500a5a7570dbe61960398add4410d278b21cd9708e6d9743f374d544fc055227f1001c29c1ea3b'

e=bytes.fromhex(testheader)
e = hashlib.sha256(e).digest()
e = hashlib.sha256(e).digest()
e= e.hex()
e=hex_to_little(e)
print(e)

#블록 100000
def print_headerinfo(bheader):
    tmp = bheader
    ver = tmp[:8]
    ver = hex_to_little(ver)
    tmp = tmp[8:]

    prehash = tmp[:64]
    prehash = hex_to_little(prehash)
    tmp = tmp[64:]

    mroot = tmp[:64]
    mroot = hex_to_little(mroot)
    tmp = tmp[64:]

    time = tmp[:8]
    time = hex_to_little(time)
    tmp = tmp[8:]

    nbits = tmp[:8]
    nbits = hex_to_little(nbits)
    tmp = tmp[8:]

    nonce = tmp
    nonce = hex_to_little(nonce)

    print("version:", ver)
    print("pre hash:", prehash)
    print("Merkle root:", mroot)
    print("time:", time)
    print("nbits:", nbits)
    print("nonce:", nonce)

    return ver, prehash, mroot, time, nbits, nonce

def set_bit(nbits):
    nbit_len = nbits[:2]
    nbit_len = int(nbit_len,16)


    tmp = nbits[2:]
    while len(tmp)!=(nbit_len<<1):
        tmp = tmp+'00'

    while len(tmp)<64:
        tmp = '00'+tmp
    return tmp

def calc_difficulty(nbits):
    gen = '1d00ffff'
    tmp_gen = set_bit(gen)
    tmp_curr = set_bit(nbits)

    return int(tmp_gen,16)/int(tmp_curr,16)

ver, prehash, mroot, time, nbits, nonce = print_headerinfo(testheader)


def mining(ver, prehash, mroot, time, nbits, nonce=0):

    tmp = hex_to_little(ver)
    tmp = tmp+hex_to_little(prehash)
    tmp = tmp+hex_to_little(mroot)
    tmp = tmp+hex_to_little(time)
    tmp = tmp+hex_to_little(nbits)

    #nonce = 0
    tmp_nonce = nonce
    target_bit = set_bit(nbits)
    target_bit = int(target_bit,16)
    flag = 0
    while flag==0:
        header_tmp = tmp
        nonce_tmp = dec_to_lestr(tmp_nonce,4)
        header_tmp = header_tmp + nonce_tmp
        e=bytes.fromhex(header_tmp)
        e = hashlib.sha256(e).digest()
        e = hashlib.sha256(e).digest()
        e= e.hex()
        e=hex_to_little(e)

        founded_val = int(e,16)
        if founded_val<target_bit:
            print("nonce:", hex(tmp_nonce))
            print("e:", e)
            flag=1
        else:
            tmp_nonce = tmp_nonce+1





tmp=set_bit(nbits)
print(tmp)
diff = calc_difficulty(nbits)
print("difficulty:", diff)

founded_val = int(e,16)
tmp_val = int(tmp,16)

if founded_val<tmp_val:
    print("right")
else:
    print("somthing went wrong...")
    
print("====mining starts====")
mining(ver, prehash, mroot, time, nbits, int(nonce,16)-20)
nbits = '1f00ffff'
mining(ver, prehash, mroot, time, nbits)

txid = ['8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87','fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4','6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4','e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d']

mroot = merkle_tree(txid)
print("mroot:", mroot)
#f3e94742aca4b5ef85488dc37c06c3282295ffec960994b2c0d5ac2a25a95766

ver='00000001'
prehash='000000000002d01c1fccc21636b607dfd930d31d01c3a62104612a1719011250'
time = '4d1b2237'
nbits ='1b04864c'
nonce = 274148111

mining(ver, prehash, mroot, time, nbits, nonce-10)

import requests

height = 967266
url = f"https://mempool.space/api/block-height/{height}"
block_hash = requests.get(url).text
print(block_hash)

url = f"https://mempool.space/api/block/{block_hash}/txids"
txids = requests.get(url).json()

print("Number of tx:", len(txids))
print(txids[:5])
print(merkle_tree(txids))
#9c9801f49b43a95138f794ef483fa85cb4a992145dc0398d73b34b86858cee57


ver="22a14000"
prehash="0000000000000000000122cdcfb603d7a7f6ea3154fa74e61ddc4fbf9e9832ec"
mroot=merkle_tree(txids)
# 1789553422
time="6aaa6b0e"
# 386,020,702
nbits="1702355e"
# 2,707,543,489
nonce=2707543489
mining(ver, prehash,mroot,time,nbits,nonce-10)
#00000000000000000000bfd969a01a3952693ef731d8125f8be18306ebcbaad0
#00000000000000000000bfd969a01a3952693ef731d8125f8be18306ebcbaad0

#nbits = 1702355e
print(set_bit("1d00ffff"))
print(set_bit("1b04864c"))
print(set_bit("1702355e"))