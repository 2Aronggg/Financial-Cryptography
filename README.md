# Financial Cryptography

금융암호 수업에서 다룬 암호 알고리즘과 블록체인 기술을 구현하고 실습한 내용을 정리한 저장소
격자 기반 암호와 FrodoKEM부터 ECDSA, 비트코인 트랜잭션, 작업 증명, 스마트 컨트랙트까지의 구현을 포함

## 주요 내용

### 격자 기반 암호와 FrodoKEM

- `MID/코드/toy_lattice.py`: 행렬 연산, 가우시안 샘플링, 키 생성, 암호화와 복호화를 포함한 간소화된 격자 암호 구현
- `MID/코드/frodo_kem_fixed.py`: FrodoKEM의 키 생성, 캡슐화와 역캡슐화를 Python으로 구현
- `MID/코드/week3_frodkem.ipynb`: FrodoKEM 구현과 가우시안 분포 실험을 정리한 Jupyter Notebook
- `MID/코드/week6_1차_Gaussian.c`: C로 구현한 가우시안 샘플러 실습
- `MID/코드/week6_2차_FrodoKEM.c`: 행렬 연산, 인코딩, 패킹 및 KEM 과정을 포함한 C 구현
- `MID/코드/fips202.c`, `MID/코드/fips202.h`: FrodoKEM에서 사용하는 SHAKE128 및 SHAKE256 구현

FrodoKEM 코드는 동작 과정을 확인하기 위해 격자 차원 `n`을 8로 축소한 학습용 

### 타원곡선 암호와 비트코인

- `FIN/code/ecdsa.py`: secp256k1 매개변수를 이용한 키 생성, 서명 및 검증 구현
- `FIN/code/wk9.py`, `FIN/code/week9.py`: Base58 인코딩, WIF 개인키 형식 및 비트코인 테스트넷 주소 생성
- `FIN/code/wk10.py`, `FIN/code/week10.py`: 트랜잭션 직렬화와 서명, TXID 및 머클 루트 계산, 블록 헤더 분석과 작업 증명 실습
- `FIN/code/toyblockchain.py`: 블록, 트랜잭션, 메모리 풀, 채굴, 잔액 계산 및 체인 검증을 포함한 간단한 블록체인 구현

### 스마트 컨트랙트

- `FIN/code/hello.sol`: 함수 호출과 이벤트 발생을 확인하는 기본 Solidity 컨트랙트
- `FIN/code/voting.sol`: 후보자 등록, 중복 투표 방지, 투표 집계 및 조회 기능을 구현한 투표 컨트랙트

## 실행 환경

- Python 3
- Jupyter Notebook
- C 컴파일러
- Solidity 0.8.30

일부 Python 예제에는 추가 패키지가 필요

```bash
pip install requests matplotlib
```

## 실행 예시

저장소 최상위 디렉터리에서 다음과 같이 실행 가능

```bash
python "MID/코드/toy_lattice.py"
python "MID/코드/frodo_kem_fixed.py"
python -m FIN.code.toyblockchain
```

C 구현은 GCC를 기준으로 다음과 같이 빌드할 수 있음

```bash
gcc -std=c11 -O2 -o frodo "MID/코드/week6_2차_FrodoKEM.c" "MID/코드/fips202.c"
```

Solidity 코드는 Remix IDE 또는 Solidity 0.8.30을 지원하는 개발 환경에서 컴파일 가능

## 주의사항

이 저장소의 코드는 암호 알고리즘의 구조와 동작을 이해하기 위한 학습용 구현이며
난수 생성, 매개변수, 검증 절차 및 키 관리 방식이 실제 서비스에 필요한 보안 요구사항을 충족하지 않을 수 있으므로 
실제 자산, 운영 환경 또는 보안 제품에 사용해서는 안 됨
코드에 포함된 고정 키와 주소는 실습 데이터로만 취급하고 실제 비밀키로 교체 금지

시험 문제, 과제 원문 및 강의 자료는 저장소에 포함하지 않았음
