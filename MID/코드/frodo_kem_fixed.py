import random
import hashlib

D = 15
# q: 모듈러스. 모든 행렬 연산은 mod q (2^15) 위에서 이루어짐
q = 32768 #2^15

# mod1: q-1 (15비트 마스크). x & mod1 == x mod q 로 빠르게 mod 연산할 때 사용
modq = 0x7fff

# n: 격자 차원. 행렬 A가 n x n. 실제 FrodoKEM-640은 640, 지금은 연습용 작은 값
n= 8 #640
# nbar: 비밀 행렬 S, 에러 행렬 E의 열(행) 수. 공개키 B = A*S + E 가 n x nbar
nbar = 8
# B: 메시지 한 원소당 인코딩하는 비트 수 (원소 하나에 2비트를 실어 보냄)
B = 2

# ---- 시드/솔트 길이 (bit 단위) ----
# lenA: 행렬 A를 생성하기 위한 시드(seedA)의 길이
lenA = 128 #bit 길이
# lenSEC: 보안 강도 / 공유 비밀 길이
lenSEC = 128
# lenSE: 비밀 S, 에러 E를 샘플링할 때 쓰는 시드(seedSE)의 길이
lenSE = 256
# lenSALT: 캡슐화 시 사용하는 salt 길이
lenSALT = 256

CDFtab=[4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767]


# nrow x ncol 크기의 영행렬 생성 (원소가 전부 0인 1차원 리스트 반환)
def gen_zeromat(nrow, ncol): 
    M=[0]*(nrow*ncol)
    return M

# 1차원 리스트로 저장된 행렬을 nrow x ncol 모양으로 보기 좋게 출력 (디버깅용)
def print_mat(M, nrow, ncol):
    for i in range(nrow):
        for j in range(ncol):
            print(M[i*ncol+j], end=' ') #첫번째 행의 원소 먼저 출력
        print("")
    
# 같은 크기의 두 행렬을 원소별로 더함 (FrodoKEM의 B = A*S + E 같은 계산에 쓰임)
# 주의: 매개변수 이름 len 이 내장함수 len() 을 가려버려서, 이 함수를 호출하면 len(X)에서 에러가 남
#       (코드는 그대로 두었지만 나중에 쓸 때는 매개변수 이름을 바꿔야 함)
# 또한 mod q 처리는 하지 않으므로 필요하면 호출한 쪽에서 & mod1 해줘야 함
def mat_add(X, Y): #행렬 X와 Y의 합 -> 같은 배열에 있는 애들 더하면 됨
    Z = []
    for i in range(len(X)):
        Z.append((X[i]+Y[i])&modq)
    return Z


def mat_sub(X, Y): #행렬 X와 Y의 합 -> 같은 배열에 있는 애들 더하면 됨
    Z = []
    for i in range(len(X)):
        Z.append((X[i]-Y[i])&modq)
    return Z


# 행렬 곱 Z = X * Y.  X: rowX x colX,  Y: colX x colY,  결과 Z: rowX x colY
# (X의 열 수 == Y의 행 수 여야 곱셈이 가능해서 colX 하나만 받음)
# 삼중 for문: i = X의 행, j = Y의 열, k = 둘이 곱해져 더해지는 내부 인덱스
def mat_mul(X, Y, rowX, colX, colY): 
    #행과 열의 곱셈 -> 행렬 곱셈
    #row X랑 col Y가 같아야지 곱셈을 할 수 있으니까 그냥
    #한개만 입력받음
    # 결과를 누적할 영행렬 준비
    Z = gen_zeromat(rowX, colY)
    for i in range(rowX):
        for j in range(colY):
            for k in range(colX):
                # Z[i][j] += X[i][k] * Y[k][j]  (1차원 인덱스로 변환한 것)
                # 여기서도 mod q 는 하지 않음
                Z[i*colY+j] = (Z[i*colY+j]+(X[i*colX+k]*Y[k*colY+j]))&modq
    return Z

#0 : not same
#1 : same
def is_same_mat (X,Y):
    if len(X)!= len(Y):
        return 0
    
    for i in range (len(X)):
        if X[i]!=Y[i]:
            return 0
    return 1
    




# 16비트 난수 r 하나로 이산 가우시안 분포를 따르는 정수 하나를 뽑는 함수 (CDF 테이블 방식)
# FrodoKEM에서 비밀 S와 에러 E의 원소를 만들 때 사용 (평균 0, 작은 값 위주)
# 분기(if)를 쓰지 않고 비트 연산만 사용 -> 값에 따라 실행 시간이 달라지지 않는 constant-time 구현
def GaussSampler(r): #r은 16비트 -> 알고리즘 상에서는 rnd에 해당
    # s: 샘플 크기(절댓값)를 누적할 변수
    s = 0
    # 최하위 1비트는 부호 결정용 (0이면 +, 1이면 -)
    sign = r&1  
    # 나머지 15비트(0~32767)는 CDF 테이블과 비교할 값
    rtmp = r>>1
    # 테이블의 모든 항목과 비교 (조기 종료하지 않음 = constant-time)
    for i in range(len(CDFtab)):
        # CDFtab[i] - rtmp 가 음수(= rtmp가 CDFtab[i]보다 큼)이면 16비트로 잘랐을 때 최상위 비트가 1
        # >>15 로 그 비트만 꺼내면 '초과하면 1, 아니면 0'. 이걸 다 더하면
        # rtmp가 넘어선 테이블 칸의 개수 = 샘플 값(절댓값) s 가 됨
        s=s+(((CDFtab[i]-rtmp)&0xffff)>>15) 
    # 부호 적용: sign=0 이면 s, sign=1 이면 -s
    s = s*(-1)**sign
    # 가우시안 분포를 따르는 정수 샘플 반환
    return s

#input : bit string : (B*nbar*nbar) bit - 고정된 길이가 들어옴
#output : Matrix : nbar x nbar matrix - 고정된 행렬이 튀어나옴 
def Encoder(u):
    M = gen_zeromat(nbar, nbar)
    utmp=u
    for i in range(nbar*nbar):
        M[i] = (utmp&0x3)<<(D-B) 
        utmp=utmp>> B 
    return M

def Decoder(M):
    u = 0
    cnt = nbar * nbar -1
    const = 1<<(D-B-1)
    while cnt >= 0:
        k = (M[cnt]+const) >> (D-B)
        u = u^(k&0x3) 
        u = u << 2
        cnt = cnt - 1
    u = u >> 2
    return u

   
def Pack(M):
    #행렬 M을 1차원 리스트로 받아서, 각 원소를 2비트씩 이어붙여서 하나의 정수로 반환
    u = 0
    cnt = len(M) -1 
    #임의의 행렬이기 때문에 nbar가 아니라 len으로
    while cnt >= 0:
        u = u^(M[cnt]&modq) 
        u = u << D
        cnt = cnt - 1
    u = u >> D
    return u


def Unpack(u, nrow, ncol):
    #정수 u를 받아서, 2비트씩 잘라서 nrow x ncol 행렬로 만들어 반환
    M = gen_zeromat(nrow, ncol)
    utmp=u
    for i in range(nrow*ncol):
        M[i] = (utmp&modq) 
        utmp=utmp>> D 
    return M

# 16비트 정수 i 의 상위 바이트와 하위 바이트를 서로 맞바꾸는 함수 (엔디안 변환, 바이트 스왑)
# 예) 0x0102 -> 0x0201
# Gen 에서 행 번호 i 를 16비트 little-endian 바이트 순서로 바꿔 시드 앞에 붙일 때 사용
# (함수 이름 tras_end 는 'trans endian' 의 줄임말로 보임)
def tras_end(i):
    # 하위 8비트만 추출 (예: 0x0102 -> 0x02)
    ilo = i&0xff 
    # 상위 8비트만 추출 (예: 0x0102 -> 0x0100)
    ihi = i&0xff00
    # 상위 바이트를 오른쪽으로 8비트 밀어 하위 자리로 내림 (0x0100 -> 0x01)
    out = ihi>>8
    # 하위 바이트를 왼쪽으로 8비트 밀어 상위 자리로 올린 뒤 합침 (0x01 ^ 0x0200 = 0x0201)
    out = out^(ilo<<8)
    # 바이트 순서가 뒤집힌 16비트 값 반환
    return out



# 시드 seed 로부터 공개 행렬 A (n x n) 를 생성하는 함수 (FrodoKEM 의 Frodo.Gen, SHAKE128 방식)
# 핵심 아이디어: A 전체를 저장/전송하지 않고 짧은 시드(seedA, lenA=128비트)만 공유하면
#               양쪽에서 똑같은 A 를 다시 만들어낼 수 있음 (행마다 SHAKE128 을 따로 돌림)
# 입력: seed - lenA(128)비트 정수
# 출력: A 는 1차원 리스트(행 우선)이고, 원소 하나는 16비트 값
def Gen(seed):
    # n x n 영행렬 준비 (1차원 리스트, A[i][j] = A[i*n+j])
    A = gen_zeromat(n,n)
    # 행 i 마다 독립적으로 난수열을 만들어 한 행을 채움
    for i in range (n):
        # 행 번호 i 를 바이트 스왑 (16비트 little-endian 표현)
        b = tras_end (i)
        # 행 번호를 seed 의 윗자리(lenA 비트 위)로 올림 -> [행 번호 | seed] 형태로 이어붙일 자리 확보
        b = b<<lenA
        # 비어 있는 아래 lenA 비트에 seed 를 채워 넣음 (XOR 이지만 겹치는 비트가 없어서 사실상 이어붙이기)
        # -> 행마다 입력이 달라지므로 행마다 서로 다른 난수열이 나옴
        b = b^seed
        # 정수를 문자열로 바꿔 바이트로 인코딩 (hashlib 은 bytes 만 입력받기 때문)
        b = repr(b).encode()
        # SHAKE128 로 2*n 바이트(= n개의 16비트 값)를 뽑아 16진수 문자열로 받음
        c = hashlib.shake_128(b).hexdigest(2*n)
        # 16진수 문자열을 하나의 큰 정수로 변환 (앞쪽 바이트가 상위 비트)
        c = int(c, 16)
        # 큰 정수를 16비트씩 잘라 행의 원소로 저장
        # 하위 16비트부터 꺼내므로 뒤쪽 열(j=n-1)부터 거꾸로 채움 -> 앞쪽 바이트가 A[i][0] 이 됨
        for j in range(n-1, -1, -1):
            # 하위 16비트 추출. 주의: & 0xffff 라서 16비트 값이므로, q=2^15 로 줄이려면 & modq 가 추가로 필요
            A[i*n+j] =c&0xffff
            # 방금 저장한 16비트를 버리고 다음 16비트가 하위로 오게 이동
            A[i*n+j] =A[i*n+j]&modq
            c = c>>16
    # 완성된 n x n 행렬 A 반환
    return A


def frodo_shake(msg, bitlen):
    blen = bitlen >> 3 
    #바이트를 비트로 만드는데 8로 나누는 것 
    #2의 세제곱이니까 옆으로 세칸 미는 것
    c = repr(msg).encode()
    c = hashlib.shake_128(c).hexdigest(blen)
    c = int(c,16)
    return c

def SampleMatrix(r, nrow, ncol):
    M = gen_zeromat(nrow, ncol)
    rtmp = r
    cnt = nrow*ncol - 1
    while cnt >= 0:
        a = rtmp&0xffff
        M[cnt] = GaussSampler(a)
        #a를 샘플에 넣어서 뽑힌 가우시안을 행렬에 넣어서 카운트
        rtmp = rtmp >> 16
        cnt = cnt - 1
    return M


#입력은 없고 출력은 시크릿, 퍼블릭 키
def Frodo_keygen():
    s = random.randrange(0, 2**lenSEC)
    seedSE = random.randrange(0,2**lenSE)
    z= random.randrange(0, 2**lenA)

    #2번째 frodokem
    #seed A를 shake 함수로 뽑아내는 것
    seedA = frodo_shake(z,lenA)
    A = Gen(seedA)

    #4
    r = 0x5f
    r = r<< lenSE
    r = r^seedSE
    r = frodo_shake(r, 32*n*nbar)

    #6
    E = SampleMatrix (r,n,nbar)
    r = r >> (16*n*nbar)

    #5
    S = SampleMatrix (r,n,nbar)

    #7
    Bmat = mat_mul(A,S,n,n,nbar) # 그럼 여기서 B는 n x nbar가 됨
    Bmat = mat_add(Bmat, E)
    b = Pack(Bmat)

    #9
    #퍼블릭 키에 해당되는 것
    pkh = seedA
    print ("KEYGEN seedA:", hex(seedA))

    pkh = pkh << (D*n*nbar)
    print ("KEYGEN pkh1:", hex(pkh))
    print ("KEYGEN b:", hex(b))

    pk = pkh^b #seedA ㅣㅣ b
    print ("KEYGEN pk:", hex(pk))
    pkh = frodo_shake(pk, lenSEC)


    sk = s
    sk = sk << lenA
    sk = sk << (D*n*nbar) #seedAㅣㅣb
    sk = sk^pk #sㅣㅣ seedAㅣㅣb

    packS = Pack(S) #D*n*nbar
    sk = sk << (D*n*nbar)
    sk = sk^packS #sㅣㅣ seedAㅣㅣb ㅣㅣs
    sk = sk << lenSEC
    sk = sk^pkh #sㅣㅣ seedAㅣㅣb ㅣㅣsㅣㅣpkh

    return pk, sk


def Frodo_Encap (pk) :
    #1 : u랑 salt를 뽑는다
    u = random.randrange(0, 2**lenSEC) 
    salt = random.randrange(0, 2**lenSALT)

    #2 pkh 생성
    pkh = frodo_shake(pk, lenSEC)

    #3
    pkh = pkh << lenSEC
    pkh = pkh ^ u #지금 pkh에 u가 달라붙은 상태
    pkh = pkh << lenSALT
    pkh = pkh ^ salt #pkh ㅣㅣ u ㅣㅣsalt


    seed_k = frodo_shake (pkh, lenSE + lenSEC)

    seedSE = seed_k >> lenSEC
    k = seedSE << lenSEC
    k = k ^ seed_k #seedSE랑 k를 뗴어냄

    #4 : shake를 넣어서 r을 생성

    r = 0x96
    r = r << lenSE
    r = r ^ seedSE #0x96 ㅣㅣ seedSE를 붙인 형태
    r = frodo_shake(r, 16*(2*n*nbar+nbar*nbar))

    #E 프라임 = Epp 생성 과정
    Epp = SampleMatrix(r, nbar, nbar) #9
    r = r>>(nbar*nbar*16)

    Ep = SampleMatrix(r, nbar, n) #6
    r = r >>(nbar*n*16)

    Sp = SampleMatrix (r, nbar, n) #5

    #7
    seedA = pk >> (n*nbar*D) #퍼블릭 키를 D에 맞게 이동시키는 것
    b = seedA << (n*nbar*D)
    b = pk^b #o과의 xor을 통해 b만 따로 떨어트려서 복원시키는 것 
    A = Gen (seedA)
    Bp = mat_mul(Sp, A, nbar, n, n) #7
    #Sp의 앞 뒤 컬럼을 가져와서 곱하는 것 

    Bp = mat_add (Bp, Ep) #7 Bp = SpA + Ep

    c1 = Pack (Bp) #8

    #행렬로 표현하는 B
    Bm = Unpack (b,n, nbar) #10
    V = mat_mul (Sp, Bm, nbar, n, nbar) #11: V = SpBm Sp가 nbar*n, Bm이 n*nbar
    V = mat_add (V, Epp) #11: V = SpBm + Epp V는 nbar*nbar 행렬이 됨 
    u = Encoder(u)
    #행렬      #숫자
    c = mat_add(V, u) #12
    c2 = Pack (c) #13 

    #여기까지 c1, c2까지 연접하고 이후에 c1,c2,salt, k 합친 걸 c로 재활용 하는 것

    c = c1 << (D*nbar*nbar) #c = c1 .... 0이 붙은 형태
    c = c^c2 #c = c1ㅣㅣc2
    c = c << lenSALT #c = c1ㅣㅣc2ㅣ가 달라붙은 형태
    c = c^salt #c = c1 ㅣㅣc2ㅣㅣsalt가 다 연접된 상태이자 ct가 됨

    ss = c << lenSEC #ss = c1 c2 salt 0이 달라붙은 형태
    ss = ss^k
    ss = frodo_shake(ss, lenSEC)

    return ss, c #encap의 단계가 끝나는 것 


def Frodo_Decap (c, sk):

    #예비 단계 : ciphertaext 분해
    c1 = c >> (D*nbar*nbar+lenSALT)

    #c2 복원을 salt로 할 것 
    salt = c1 << (D*nbar*nbar+lenSALT) #c1을 이동해서 0을 채운 것
    salt = c^salt #c2랑 salt가 남게 되는 것

    c2 = salt >> (lenSALT)
    salt = salt ^ (c2 << lenSALT)
    #여기까지 하면 c1 c2 salt까지 전부 복원한 것

    #2번째 예비단계 : secret key 분해 

    s = sk >> (lenA + D*n*nbar + D*n*nbar + lenSEC)
    bSpkh = s << (lenA + D*n*nbar + D*n*nbar + lenSEC)
    bSpkh = sk ^ bSpkh
    #남아있는 애들은 seedA b S pkh가 됨 그래서 변수명을 seedA가 아니라 남아있는 애들인 b s pkh로 바꿈
    seedA = bSpkh >> (D*n*nbar + D*n*nbar + lenSEC)

    bSpkh = bSpkh ^ (seedA << (D*n*nbar + D*n*nbar + lenSEC))
    b = bSpkh >> (D*n*nbar + lenSEC)
    bSpkh = bSpkh ^ (b << (D*n*nbar + lenSEC)) #b S pkh 에서 b를 떼어내서 S pkh만 남김
    packS = bSpkh >> lenSEC

    pkh = packS << lenSEC
    pkh = bSpkh ^ pkh
    #그럼 지금 다 떼서 사라짐 


    Bp = Unpack (c1, nbar, n) 
    C = Unpack (c2, nbar, nbar)
    S = Unpack (packS, n, nbar)
    M = mat_mul (Bp, S, nbar, n, nbar) 
    #sㅣㅣ seedAㅣㅣb ㅣㅣSㅣㅣpkh -> 여기서 S를 복원하는 것 
    M = mat_sub (C, M) 

    up = Decoder (M)
    #5
    seed_k = pkh << lenSEC
    seed_k = seed_k ^ up #pkh up
    seed_k = seed_k << lenSALT
    seed_k = seed_k ^ salt #pkh up salt
    seed_k = frodo_shake (seed_k, lenSE+lenSEC)

    seedP = seed_k >> lenSEC
    kp = seedP << lenSEC #seedSE 옆에 0000 차있는 상태
    kp = seed_k ^ kp #0으로 차있는 걸 xor 해서 kp만 남김


    #6
    r = 0x96
    r = r << lenSE
    r = r ^ seedP #0x96에 seedSE가 달라붙음
    r = frodo_shake (r, 16*(2*nbar*n+nbar*nbar))

    Epp = SampleMatrix (r, nbar, nbar)
    r = r>>(16*nbar*nbar)
    Ep = SampleMatrix(r, nbar, n)
    r = r >> (16*nbar*n)
    Sp = SampleMatrix (r, nbar, n)

    #9
    A = Gen (seedA)

    #10
    Bpp = mat_mul (Sp, A, nbar, n, n) #S'A
    Bpp = mat_add (Bpp, Ep) #S'A + E'

    Bm = Unpack (b, n, nbar)
    V = mat_mul (Sp, Bm, nbar,n, nbar) #S'B + E''
    V = mat_add (V, Epp)
    u = Encoder (up)
    Cp = mat_add (V,u) #V + encode9U

    if is_same_mat(Bp, Bpp) == 1 and is_same_mat(C, Cp) == 1:
        kbar = kp
    else: 
        kbar = s

    ss = c << lenSEC #c1 c2 salt 뒤에 0까지 있음
    ss = ss^kbar #c1 c2 slat kbar
    ss = frodo_shake (ss, lenSEC)

    return ss
     
    
pk, sk = Frodo_keygen()
ss1, c = Frodo_Encap (pk)
ss2 = Frodo_Decap (c, sk)

print ("ss1:", ss1)
print ("ss2:", ss2)
print ("공유키 일치:", ss1 == ss2)


""""
# ---- 아래는 위에서 만든 함수들이 잘 동작하는지 확인하는 간단한 테스트 ----
M = [1,2,3,4,5,6]
print_mat(M, 3, 2) #3행 2열의 행렬로 출력

# 테스트용 2x1 행렬 N
N = [2, -1]
# 기대 결과: [1*2+2*(-1), 3*2+4*(-1), 5*2+6*(-1)] = [0, 2, 4]  (출력 결과와 일치)
ret = mat_mul(M, N, 3, 2, 1) #3행 2열의 행렬 M과 2행 1열의 행렬 N을 곱함
print("mat mull result")
print_mat(ret, 3, 1) #3행 1열의 행렬



#인코더 디코더 결과 확인
u = 0b1010101010101010101010101010101010101111111111111111
M = Encoder(u)

for i in M:
    print(hex(i), end=' ')

up=Decoder(M)

print("u:", u)
print("up:",up)


M=[0b111111111111111,0b101010101010101010101010101010]
u= Pack(M)
print("u:", bin(u))

Mp = Unpack(u, 1, 2) #1행 2열
for i in Mp:
    print(bin(i), end=' ') #출력하면 원래의 행렬 M이 나오게 됨

"""
    
