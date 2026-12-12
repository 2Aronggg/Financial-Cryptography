import hashlib
import time 
from FIN.code.ecdsa import *
import FIN.code.ecdsa as ecdsa 
class block:
    def __init__(self,timestamp,trans,previoushash):
        self.timestamp = timestamp
        self.data = trans
        self.previoushash = previoushash
        self.nonce = 0 
        self.hash = self.calchash()

    def calchash(self):
        # 전체는 string으로 입력
        data=''
        for i in self.data:
            data = data + i.data

        msg = self.timestamp + data + self.previoushash + hex(self.nonce)[2:]
        msg = msg.encode()
        msg = hashlib.sha256(msg).hexdigest()

        return msg

    def mineblock(self, difficulty):
        nonce = 0 
        msg = self.hash

        cmp = '0'*difficulty

        #transsting
        data=''
        for i in self.data:
            data = data + i.data

        while msg[:difficulty] != cmp:
            nonce = nonce + 1
            msg = self.timestamp + data + self.previoushash + hex(nonce)[2:]
            msg = msg.encode()
            msg = hashlib.sha256(msg).hexdigest()

        self.hash = msg
        self.nonce = nonce


class transaction:
    def __init__(self, fromAddr, toAddr, amount):
        self.fromAddr = fromAddr
        self.toAddr = toAddr
        self.amount = amount
        self.data = fromAddr + toAddr + hex(amount)[2:]
        self.sig = ''
        self.rlen = 0
        self.slen = 0 

    def signTransaction(self, priv):
        r, s = ecdsa.ecdsa_siggen(self.data, priv)
        self.sig = hex(r)[2:] + hex(s)[2:]
        self.rlen = len(hex(r)[2:])
        self.slen = len(hex(s)[2:])

    def isTransValid(self, pub):
        if len(self.sig)==0:
            print("no signature")
            return 0
        return 1

class blockchain:
    def __init__(self):
        self.chain = []
        gen_block = block(hex(int(time.time()))[2:], [transaction('0', 'addr1', 100)],'0')
        self.chain.append(gen_block)
        self.len = 1
        self.difficulty = 4
        self.mempool=[]
        self.reward = 100

    def getlatestblock(self):
        return self.chain[-1]

    def addBlock(self,timestamp,data):
        newblock = block(timestamp,data,'')
        newblock.previoushash = self.getlatestblock().hash
        #newblock.hash = newblock.calchash()
        newblock.mineblock(self.difficulty)
        self.chain.append(newblock)
        self.len += 1

    def mineMempool(self, rewardAddr, timestamp):
        newblock = block(timestamp, self.mempool, '')
        newblock.previoushash = self.getlatestblock().hash
        newblock.mineblock(self.difficulty)
        self.chain.append(newblock)
        self.len += 1 
        self.mempool = []
        self.mempool.append(transaction('0', rewardAddr, self.reward))

    def createTransactions(self, trans):
        self.mempool.append(trans)

    def addTransactions(self, trans):
        if trans.isTransValid(trans.fromAddr) ==1:
            self.mempool.append(trans)

    def getBalance(self, addr):
        balance = 0
        for i in self.chain:
            for j in i.data:
                if j.fromAddr == addr:
                    balance = balance - j.amount
                if j.toAddr == addr:
                    balance = balance + j.amount
        return balance 


    def isChainValid(self):
        for i in range(1, self.len):
            currBlock = self.chain[i]
            preBlock = self.chain[i-1]

            if currBlock.hash != currBlock.calchash():
                return 0
            if currBlock.previoushash != preBlock.hash:
                return 0
        return 1

    def print_blockchain(self):
        for i in range(self.len):
            print("Block index: ", i)
            print("Timestamp: ", self.chain[i].timestamp)
            print("== Transactions ==")
            cnt = 0 
            for j in self.chain[i].data:
                print(" * transaction no #: ", cnt)
                print("   from: ", j.fromAddr)
                print("   to: ", j.toAddr)
                print("   amount: ", j.amount)
                cnt = cnt + 1
            print("=============")
            print("previous hash: ", self.chain[i].previoushash)
            print("hash: ", self.chain[i].hash)
            print("")
        print("mempool: ", self.mempool)
        print("")

def gen_curr_time():
    tmp = int(time.time())
    tmp = hex(tmp)[2:]
    return tmp

sswucoin = blockchain()

#sswucoin.createTransactions(transaction('addr1', 'addr2', 100))
#addr1 공개키/개인키 생성
d1, qx1, qy1 = ecdsa.ecdsa_keygen()
Addr1 = hex(qx1)[2:] + hex(qy1)[2:]

d2, qx2, qy2 = ecdsa.ecdsa_keygen()
Addr2 = hex(qx2)[2:] + hex(qy2)[2:]

tx1 = transaction(Addr1, Addr2, 100)
tx1.signTransaction(d1)
sswucoin.addTransactions(tx1)

sswucoin.mineMempool('addr3', gen_curr_time())
sswucoin.print_blockchain()
print("balance ADDR1: ", sswucoin.getBalance(Addr1))
print("balance ADDR2: ", sswucoin.getBalance(Addr2))
print("is block valid?: ", sswucoin.isChainValid())