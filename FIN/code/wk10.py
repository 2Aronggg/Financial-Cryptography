import FIN.code.ecdsa as ecdsa
import hashlib
import binascii
import datetime

b58="123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
myval = "n2ozAmaunMGwPDjtxmZsyxDRjYAJqmZ6Dk"
#private key: 67890811775406362941536665976984204104551933390879444262631028091722798890419
#Qx: 57023492527289912263462207647432165722142132173700104079226306304116253124108
#Qy: 97059755190786193400647729977794157546907183089076927674839931071383483571250
d= 67890811775406362941536665976984204104551933390879444262631028091722798890419
qx= 57023492527289912263462207647432165722142132173700104079226306304116253124108
qy= 97059755190786193400647729977794157546907183089076927674839931071383483571250

txin=[['af76a8c5f315d20024166c28bdd48aed17e04c6fca330f6698e45e9f1736a755',0],['4d89764cf5490ac5023cb55cd2a0ecbfd238a216de62f4fd49154253f1a75092',2]]
txout=[[0.03664619,"mt6URnuGsPZxDAPYLEBypA4BBbZ36cH9yv"],[0.0172902,"mvqjQUERnKZbH9knpka5HEsQ9eraQrEQQa"]]

# 입력 : 정수 -> 지정된 바이트 질의 little-endian
def dec_to_lestr(n, outlen):
    return n.to_bytes(outlen, 'little').hex()

# hex byte string 'abcde'
def hex_to_little(n):
    return bytes.fromhex(n)[::-1].hex()

#basw58 -> int
def base58_to_int(s):
    ret = 0
    for i in s:
        ret = ret+b58.find(i)
        ret = ret*58
    ret = ret//58
    return int(ret)

def int_to_hex32(n):
    return format(n, '064x')

def gen_txid(txin, txout, d, qx, qy, myval):
    #input field
    #ver(4bytes) input count(1byte)
    head = dec_to_lestr(1,4) 
    head += dec_to_lestr(len(txin), 1)

    #output field
    #outputcnt val sl spubk locktime
    outputhead = dec_to_lestr(len(txout), 1)
    for i in range(0, len(txout)):
        tmpval = int(txout[i][0]*(10**8)) #bit -> satoshi
        tmpval = dec_to_lestr(int(tmpval), 8)

        spk = hex(base58_to_int(txout[i][1]))[2:]
        spk = spk[2:len(spk)-8]
        spk = '76a914'+spk+'88ac'

        tmpval=tmpval+'19'+spk

        outputhead += tmpval
    outputhead=outputhead+'00000000'

    intmp=[]
    sigtmp=[]
    for i in range(0, len(txin)):
        tmpin = hex_to_little(txin[i][0])
        tmpin = tmpin + dec_to_lestr(txin[i][1], 4)
        intmp.append(tmpin)

    #서명시작
    #head - intmp[j]
    #ver input cnt previous output index 00 ffffffff
    spk = hex(base58_to_int(myval))[2:]
    spk = spk[2:len(spk)-8]
    spk = '76a914'+spk+'88ac'

    for i in range(len(intmp)):    
        tmp = head
        for j in range(0,i):
            tmp = tmp + intmp[j]+'00'+'ffffffff'

        #i번쨰
        tmp = tmp + intmp[i]+'19'+spk+'ffffffff'

        for j in range(i+1, len(intmp)):
            tmp = tmp + intmp[j]+'00'+'ffffffff'

        tmp = tmp + outputhead+'01000000'

        #sign
        r,s = ecdsa.ecdsa_siggen(tmp, d)
        r = hex(r)[2:]
        s = hex(s)[2:]

        #script sign/ p.30
        #siglen seq scripen tag-sigrlen - r tag-siglen - s hash pklen pk
        script = '02'+dec_to_lestr((len(r)>>1),1)+r+'02'+dec_to_lestr((len(s)>>1),1)+s
        
        #scipt = scriplen + tag-siglen - r + tag-siglen - s
        script = dec_to_lestr((len(script)>>1), 1)+script
        script = '30' +script + '01'
        #siglen
        script = dec_to_lestr((len(script)>>1), 1)+script
        pkey = '04'+ int_to_hex32(qx)+int_to_hex32(qy)
        plen = len(pkey)>>1

        script = script + dec_to_lestr(plen, 1)+pkey
        sigtmp.append(script)

    #total
    tmp = head
    for i in range(len(intmp)):
        tmp = tmp + intmp[i]+dec_to_lestr(len(sigtmp[i])>>1, 1)+sigtmp[i]+'ffffffff'
    tmp = tmp + outputhead+'01000000'

    #txid='0200000000'
    tmp = bytes.fromhex(tmp)
    tmp = hashlib.sha256(tmp).digest()
    txid = hashlib.sha256(tmp).digest()



    return txid.hex()





print(gen_txid(txin, txout, d, qx, qy, myval))
txid=['af76a8c5f315d20024166c28bdd48aed17e04c6fca330f6698e45e9f1736a755','4d89764cf5490ac5023cb55cd2a0ecbfd238a216de62f4fd49154253f1a75092']

def merkle_tree(txids):

    level = [bytes.fromhex(i)[::-1] for i in txids]

    while len(level) >> 1:
        if len(level)&1==1:
            level.append(level[-1])
        new_level = []
        for i in range(0, len(level), 2):
            data = level[i] + level[i+1]

            h = hashlib.sha256(data).digest()
            h = hashlib.sha256(h).digest()
            new_level.append(h)

        level = new_level
    return level[0][::-1].hex()
print(merkle_tree(txid))

testheader = "00e0872181bdbdea4e6230f84f6f8df888585e93f72b2811e7e7ce0dd10000000000000059b937cb6de1d1021184c6d60990366a4638e41295f64d694cfe45bc95604f944d5122658cec001a1f2a1a90"

e = bytes.fromhex(testheader)
e = hashlib.sha256(e).digest()
e = hashlib.sha256(e).digest()
e = e.hex()
e = hex_to_little(e)
print(e)

#블록 
def print_headerinfo(bheader):
    tmp = bheader
    ver = tmp [:8]
    ver = hex_to_little(ver)
    tmp = tmp[8:]

    prehash = tmp[:64]
    prehash = hex_to_little(prehash)
    tmp = tmp[64:]

    mroot = tmp[:64]
    mroot = hex_to_little(mroot)
    tmp = tmp[64:]

    time= tmp[:8]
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
    nbit_len = int(nbit_len, 16)
    print(nbit_len)

    tmp = nbits[2:]
    while len(tmp)!= (nbit_len<<1):
        tmp = tmp +"00"

    while len(tmp)<64:
        tmp = "00" + tmp
    
    return tmp

def calc_difficulty(nbits):
    gen = "1d00ffff"
    tmp_gen = set_bit(gen)

    tmp_curr = set_bit(nbits)

    return int(tmp_gen, 16)/int(tmp_curr, 16)


ver, prehash, mroot, time, nbits, nonce = print_headerinfo(testheader)


def mining(ver, prehash, mroot,time, nbits, nonce=0):

    tmp = hex_to_little(ver)
    tmp = tmp+hex_to_little(prehash)
    tmp = tmp+hex_to_little(mroot)
    tmp = tmp+hex_to_little(time)
    tmp = tmp+hex_to_little(nbits)

    #nonce = 0
    tmp_nonce = nonce
    target_bit = set_bit(nbits)
    target_bit = int(target_bit, 16)

    flag = 0
    while flag == 0:
        header_tmp = tmp
        nonce_temp = dec_to_lestr(tmp_nonce, 4)
        header_tmp = header_tmp + nonce_temp
        e = bytes.fromhex(header_tmp)
        e = hashlib.sha256(e).digest()
        e = hashlib.sha256(e).digest()
        e = e.hex()
        e = hex_to_little(e)

        founded_val = int(e, 16)
        if founded_val < target_bit:
            print("nonce:", hex(tmp_nonce))
            print("e", e)
            flag = 1
        else:
            tmp_nonce = tmp_nonce + 1


tmp = set_bit(nbits)
print(tmp)
diff = calc_difficulty(nbits)
print("difficulty:", diff)

founded_val = int(e,16)
tmp_val = int(tmp, 16)

if founded_val < tmp_val:
    print('right')
else:
    print('something went wrong...')

print("=====print mining starts=====")
mining(ver, prehash, mroot, time, nbits, int(nonce, 16)-20)
nbits = "1d00ffff"
#mining(ver, prehash, mroot, time, nbits)

txid = ['8c14f0db3df150123e6f3dbbf30f8b955a8249b62ac1d1ff16284aefa3d06d87', 'fff2525b8931402dd09222c50775608f75787bd2b87e56995a7bdd30f79702c4', '6359f0868171b1d194cbee1af2f16ea598ae8fad666d9b012c8ed2b79a236ec4', 'e9a66845e05d5abc0ad04ec80f774a7e585c6e8db975962d069a522137b80c1d']
mroot = merkle_tree(txid)
print('mroot:', mroot)

ver='00000001'
prehash = '000000000002d01c1fccc21636b607dfd930d31d01c3a62104612a1719011250'
time = '4d1b2237'
nbits = '1b04864c'
nonce = 274148111

mining(ver, prehash, mroot, time, nbits, nonce-10)

import requests

height = 967266
url=f"https://mempool.space/api/block-height/{height}"
block_hash = requests.get(url).text
print(block_hash)

url = f"https://mempool.space/api/block/{block_hash}/txids"
txids = requests.get(url).json()

print("Number of tx:", len(txids))
print(txids[:5])
print(merkle_tree(txids))


ver="22a14000"
prehash="0000000000000000000122cdcfb603d7a7f6ea3154fa74e61ddc4fbf9e9832ec"
mroot=merkle_tree(txids)
#1,789,553,422
time="6aaa6b0e"
# 386,020,702
nbits="1702355e"
#2,707,543,489
nonce=2707543489
mining(ver, prehash, mroot, time, nbits, nonce-10)
#000000..

print(set_bit("1d00ffff"))
print(set_bit("1b04864c"))
print(set_bit("1702355e"))