#include <stdio.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#include "fips202.h"

//FrodoKEM-640
#define D 15
#define q 32768
#define modq 0x7fff
#define n 8 //640
#define nbar 8
#define B 2
#define lenA (128 >> 3) //byte
#define lenSEC (128>>3)
#define lenSE (256>>3)
#define lenSALT (256>>3)

#define PUBLIC_KEYLEN (lenA+2*n*nbar)
#define SECRET_KEYLEN (lenSE+PUBLIC_KEYLEN+2*n*nbar+lenSEC)
#define CIPHERTEXT_LEN (2*n*nbar+2*nbar*nbar+lenSALT)
#define SHARED_SECRET_LEN lenSEC



uint16_t CDF_TABLE[13] = {4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767};
uint16_t CDF_TABLE_LEN = 13;


void mat_add(uint16_t *Z, uint16_t *X, uint16_t *Y, int mn)
{
    for(int i=0; i<mn; i++)
    {
        Z[i] = (X[i]+Y[i])&modq;
    }
}

void mat_sub(uint16_t *Z, uint16_t *X, uint16_t *Y, int mn)
{
    for(int i=0; i<mn; i++)
    {
        Z[i] = (X[i]-Y[i])&modq;
    }

}

void mat_mul(uint16_t *Z, uint16_t *X, uint16_t *Y, int rowX, int colX, int colY )
{
    for(int i=0; i<rowX; i++)
    {
        for(int j=0; j<colY; j++)
        {
            for(int k=0; k<colX; k++)
            {
                Z[i*colY+j]+=(X[i*colX+k]*Y[k*colY+j]);
            }
            Z[i*colY+j]=Z[i*colY+j]&modq;
        }
    }

}

void print_mat(uint16_t *X, int row, int col)
{
    for(int i=0; i<row; i++)
    {
        for(int j=0; j<col; j++)
        {
            printf("%d ", X[i*col+j]);
        }
        printf("\n");
    }
}

void print_mat_hex(uint16_t *X, int row, int col)
{
    for(int i=0; i<row; i++)
    {
        for(int j=0; j<col; j++)
        {
            printf("%02x ", X[i*col+j]);
        }
        printf("\n");
    }
}

void Encode(uint16_t *M, uint8_t *u, int uBytelen)
{
    int i,j;
    int cnt=0;
    uint16_t t0;

    for(i=0; i<uBytelen; i++)
    {
        t0 = u[i];
        for(j=0; j<4; j++)
        {
            M[cnt] = (t0&0x3 )<<(D-B);
            t0 = t0 >>2;
            cnt=cnt+1;
        }
    }
}

void Decode(uint8_t *u, int uBytelen, uint16_t *M)
{
    int i, j;
    int cnt=0;
    uint16_t utmp, tmp;
    uint16_t constk = 1<<(D-B-1);
    for(i=0; i<uBytelen; i++)
    {
        utmp=0;
        for(j=3; j>=0; j--)
        {
            tmp = (M[cnt+j]+constk)>>(D-B);
            utmp ^=(tmp&0x3);
            utmp = utmp<<2;
    
        }
        utmp = utmp>>2;
        u[i] = utmp;
        cnt = cnt+4;
    }
}


void Pack(uint8_t *u, uint16_t *M, int mn)
{
    //int uBytelen = (mn*D)>>3;
    //int cnt=0;
    int i;

    for(i=0; i<mn; i++)
    {
        u[2*i]=M[i]&0xff;
        u[2*i+1]=(M[i]>>8)&0xff;
    }

}

void Unpack(uint16_t *M, int mn, uint8_t *u)
{
    for(int i=0; i<mn; i++)
    {
        M[i] = u[2*i+1];
        M[i] = (M[i]<<8)^u[2*i];
    }
}



uint16_t GaussSampler(uint16_t r)
{
    uint16_t s=0;
    uint16_t sign=r&1;
    uint16_t rtmp=r>>1;

    for(int i=0; i<CDF_TABLE_LEN; i++)
    {
        s+=((CDF_TABLE[i]-rtmp)>>15);
    }
    s=((-sign)^s)+sign;

    return s;
}

void Gen(uint16_t *A, uint8_t *seed)
{
    uint8_t b[lenA+2]={0,};
    uint8_t ihi, ilo;
    uint8_t digest[2*n]={0,};
    int i,j;

    memcpy(b+2,seed,sizeof(uint8_t)*lenA);
    for(i=0; i<n; i++)
    {
        ihi = (i>>8)&0xff;
        ilo = i&0xff;
        b[0] = ilo;
        b[1] = ihi;
        shake128(digest,2*n,b,lenA+2);
        for(j=0; j<n; j++)
        {
            A[i*n+j]=digest[2*j+1];
            A[i*n+j]=A[i*n+j]<<8;
            A[i*n+j]^=digest[2*j];
        }

    }
}

void SampleMatrix(uint16_t *S, uint8_t *r, int nrow, int ncol)
{
    uint16_t t0;
    for(int i=0; i<nrow*ncol; i++)
    {
        t0 = r[2*i+1];
        t0 = t0<<8;
        t0 = t0^r[2*i];
        S[i] = GaussSampler(t0);
    }

}

void gen_random(uint8_t *out, int outlen)
{
    int i;
    for(i=0; i<outlen; i++)
    {
        out[i] = rand()&0xff;
    }
}

int is_same_mat(uint16_t *X, uint16_t *Y, int mn)
{
    int i;
    for(i=0; i<mn; i++)
    {
        if(X[i]!=Y[i])
            return 0;
    }
    return 1;
}

void Frodo_keygen(uint8_t *sk, uint8_t *pk)
{
    uint8_t s[lenSEC]={0,};
    uint8_t seedSE[lenSE+1]={0,};
    uint8_t z[lenA]={0,};

    uint8_t seedA[lenA]={0,};
    uint8_t r[4*n*nbar]={0,};
    uint8_t b[2*n*nbar]={0,};
    uint8_t seedA_b[lenA+(2*n*nbar)]={0,};
    uint8_t pkh[lenSEC]={0,};
    uint8_t packS[2*n*nbar]={0,};

    uint16_t A[n*n]={0,};
    uint16_t S[n*nbar]={0,};
    uint16_t E[n*nbar]={0,};
    uint16_t Bm[n*nbar]={0,};

    int i;
    // 1. Generate random
    gen_random(s,lenSEC);
    gen_random(seedSE+1,lenSE);
    gen_random(z,lenA);

    shake128(seedA,lenA,z,lenA);
    Gen(A,seedA);

    // 4.
    seedSE[0]=0x5f;
    shake128(r,4*n*nbar,seedSE,lenSE+1);
    SampleMatrix(S,r,n,nbar);
    SampleMatrix(E,r+(2*n*nbar),n,nbar);

    // 7
    mat_mul(Bm,A,S,n,n,nbar); // B = AS
    mat_add(Bm,Bm,E,n*nbar);

    // 8
    Pack(b,Bm,n*nbar);

    // 9
    memcpy(seedA_b,seedA,sizeof(uint8_t)*lenA);
    memcpy(seedA_b+lenA,b,sizeof(uint8_t)*(2*n*nbar));
    shake128(pkh,lenSEC,seedA_b,lenA+(2*n*nbar));

    // 10
    memcpy(pk,seedA_b,sizeof(uint8_t)*(lenA+2*n*nbar));

    memcpy(sk,s,sizeof(uint8_t)*lenSEC);
    memcpy(sk+lenSEC,seedA_b,sizeof(uint8_t)*(lenA+2*n*nbar));
    //pack
    Pack(packS,S,n*nbar);
    memcpy(sk+lenSEC+(lenA+2*n*nbar),packS,sizeof(uint8_t)*(2*n*nbar));
    memcpy(sk+lenSEC+(lenA+2*n*nbar)+(2*n*nbar),pkh,sizeof(uint8_t)*lenSEC);

}

void Frodo_Encap(uint8_t *ss, uint8_t *ct, uint8_t *pk)
{
    uint8_t u[lenSEC]={0,};
    uint8_t salt[lenSALT]={0,};
    uint8_t pkh[lenSEC]={0,};
    uint8_t seedSE_k[lenSE+lenSEC]={0,};
    uint8_t pkh_u_salt[lenSEC+lenSEC+lenSALT]={0,};

    uint8_t seedSE[lenSE+1]={0,};
    uint8_t r[2*(2*nbar*n+nbar*nbar)]={0,};
    uint8_t c1[2*n*nbar]={0,};
    uint8_t c2[2*nbar*nbar]={0,};
    uint8_t t0[CIPHERTEXT_LEN+lenSEC]={0,};

    uint16_t A[n*n]={0,};
    uint16_t Sp[n*nbar]={0,};
    uint16_t Ep[n*nbar]={0,};
    uint16_t Epp[nbar*nbar]={0,};
    uint16_t Bp[nbar*n]={0,};

    uint16_t V[nbar*nbar]={0,};
    uint16_t Bm[n*nbar]={0,};
    uint16_t U[nbar*nbar]={0,};
    uint16_t C[nbar*nbar]={0,};

    // 1
    gen_random(u, lenSEC);
    gen_random(salt, lenSALT);

    // 2
    shake128(pkh,lenSEC,pk,PUBLIC_KEYLEN);
    memcpy(pkh_u_salt,pkh,sizeof(uint8_t)*lenSEC);
    memcpy(pkh_u_salt+lenSEC,u,sizeof(uint8_t)*lenSEC);
    memcpy(pkh_u_salt+lenSEC+lenSEC,salt,sizeof(uint8_t)*lenSALT);
    shake128(seedSE_k,lenSE+lenSEC,pkh_u_salt,lenSEC+lenSEC+lenSALT);


    printf("seed SE_k: ");
    for(int i=0; i<lenSE+lenSEC; i++)
    {
        printf("%02x ", seedSE_k[i]);
    }
    printf("\n");
    //4
    seedSE[0]=0x96;
    memcpy(seedSE+1,seedSE_k,sizeof(uint8_t)*lenSE);



    shake128(r,2*(2*nbar*n+nbar*nbar),seedSE,lenSE+1);

    SampleMatrix(Sp,r,nbar,n); 
    SampleMatrix(Ep,r+(2*nbar*n),nbar,n);
    SampleMatrix(Epp,r+(2*nbar*n)+(2*nbar*n),nbar,nbar);

    Gen(A,pk);
    mat_mul(Bp,Sp,A,nbar,n,n); //Bp = Sp*A
    mat_add(Bp,Bp,Ep,nbar*n); //Bp = Sp*A+Ep
    Pack(c1,Bp,n*nbar);

    Unpack(Bm,n*nbar,pk+lenA);

    // 11.
    mat_mul(V,Sp,Bm,nbar,n,nbar); //V= SpB
    mat_add(V,V,Epp,nbar*nbar);
    Encode(U,u,lenSEC);
    mat_add(C,V,U,nbar*nbar);
    Pack(c2,C,nbar*nbar);

    // 15
    memcpy(ct,c1,sizeof(uint8_t)*(2*n*nbar));
    memcpy(ct+(2*n*nbar), c2, sizeof(uint8_t)*(2*nbar*nbar));
    memcpy(ct+(2*n*nbar)+(2*nbar*nbar), salt,sizeof(uint8_t)*lenSALT);

    // 14
    memcpy(t0,ct,sizeof(uint8_t)*CIPHERTEXT_LEN);
    memcpy(t0+CIPHERTEXT_LEN,seedSE_k+lenSE,sizeof(uint8_t)*lenSEC);
    shake128(ss,lenSEC,t0,CIPHERTEXT_LEN+lenSEC);



}

void Frodo_Decap(uint8_t *ss, uint8_t *ct, uint8_t *sk)
{
    uint16_t Bp[nbar*n]={0,};
    uint16_t C[nbar*nbar]={0,};
    uint16_t M[nbar*nbar]={0,};
    uint16_t Sp[nbar*n]={0,};
    uint16_t Ep[nbar*n]={0,};
    uint16_t Epp[nbar*nbar]={0,};
    uint16_t Bpp[nbar*n]={0,};
    uint16_t A[n*n]={0,};
    uint16_t Bm[n*nbar]={0,};
    uint16_t V[nbar*nbar]={0,};
    uint16_t Cp[nbar*nbar]={0,};
    uint16_t S[n*nbar]={0,};
    uint16_t U[nbar*nbar]={0,};


    uint8_t up[lenSEC]={0,};
    uint8_t seedSE_k[lenSE+lenSEC]={0,};
    uint8_t pkh_u_salt[lenSEC+lenSEC+lenSALT]={0,};
    uint8_t seedSE[lenSE+1]={0,};
    uint8_t r[2*(2*nbar*n+nbar*nbar)]={0,};
    uint8_t t0[CIPHERTEXT_LEN+lenSEC]={0,};

    Unpack(Bp,nbar*n,ct);
    Unpack(C,nbar*nbar,ct+(2*nbar*n));
    Unpack(S,n*nbar,sk+lenSEC+PUBLIC_KEYLEN);

    mat_mul(M,Bp,S,nbar,n,nbar); // M = Bps
    mat_sub(M,C,M,nbar*nbar); //M = C-Bps 

    // 4
    Decode(up,lenSEC,M); 

    // 5
    memcpy(pkh_u_salt,sk+(lenSEC+PUBLIC_KEYLEN+2*n*nbar),sizeof(uint8_t)*lenSEC);
    memcpy(pkh_u_salt+lenSEC,up,sizeof(uint8_t)*(lenSEC));
    memcpy(pkh_u_salt+lenSEC+(lenSEC),ct+(2*nbar*n+2*nbar*nbar),sizeof(uint8_t)*lenSALT);

    shake128(seedSE_k,lenSE+lenSEC,pkh_u_salt,lenSEC+(lenSEC)+lenSALT);
    seedSE[0]=0x96;
    memcpy(seedSE+1,seedSE_k,sizeof(uint8_t)*lenSE);

    shake128(r,2*(2*nbar*n+nbar*nbar),seedSE,lenSE+1);

    printf("seed SE_k: ");
    for(int i=0; i<lenSE+lenSEC; i++)
    {
        printf("%02x ", seedSE_k[i]);
    }
    printf("\n");
    // 7
    SampleMatrix(Sp,r,nbar,n);
    SampleMatrix(Ep,r+(2*nbar*n),nbar,n);
    SampleMatrix(Epp,r+(2*nbar*n)+2*nbar*n,nbar,nbar);

    Gen(A,sk+lenSEC);

    mat_mul(Bpp,Sp,A,nbar,n,n);
    mat_add(Bpp,Bpp,Ep,nbar*n); // Bpp = SpA+Ep

    Unpack(Bm,n*nbar,sk+(lenSEC+lenA));

    // 13
    mat_mul(V,Sp,Bm,nbar,n,nbar);
    mat_add(V,V,Epp,nbar*nbar); // V = SpB+Epp
    Encode(U,up,lenSEC);
    mat_add(Cp,V,U,nbar*nbar);

    // 15
    memcpy(t0,ct,sizeof(uint8_t)*CIPHERTEXT_LEN); // t0 = c1||c2||salt||000
    
    
    if(is_same_mat(Bp,Bpp,nbar*n)==1 && is_same_mat(C,Cp,nbar*nbar)==1)
    {
        memcpy(t0+CIPHERTEXT_LEN,seedSE_k+lenSE,sizeof(uint8_t)*lenSEC);
    }
    else{
        memcpy(t0+CIPHERTEXT_LEN,sk,sizeof(uint8_t)*lenSEC);
    }

    shake128(ss,lenSEC,t0,CIPHERTEXT_LEN+lenSEC);

}


// error -> 怨좎퀜?쇳븿
// warning -> 寃쎄퀬, ?깊엳 ??怨좎퀜?꾨맖
void Gaussian_test()
{
    int test_loop = 20;
    uint16_t r;
    uint16_t out;
    printf("== Gaussian Sampler test == \n");
    for(int i=0; i<test_loop; i++)
    {
        r = ((rand()&0xff)<<8)^(rand()&0xff);
        out = GaussSampler(r);
        printf(" %d \n", out);

    }
}

void matrix_test()
{
    uint16_t X[6]={1,2,3,4,5,6};
    uint16_t Y[6]={1,0,1,1,0,1};
    uint16_t Z[6]={1,2,3,4,5,6};
    uint16_t Z1[6]={0,};
    uint16_t Z2[4]={0,};

    printf("== Matrix add 2x3\n");
    mat_add(Z1,X,Y,6);
    print_mat(Z1,2,3);
    printf("== Matrix mul 2x3 3x2 =>2x2 \n");
    mat_mul(Z2,X,Z,2,3,2);
    print_mat(Z2,2,2);

}

void test_basic_func()
{
    //Encode decode
    uint8_t u[16]={0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa,0xaa};
    uint16_t M[nbar*nbar]={0,};
    uint8_t up[16]={0,};

    Encode(M,u,16);
    Decode(up,16,M);

    printf("== Encode/decode\n");
    for(int i=0; i<16; i++)
    {
        printf("%02x ", u[i]);
    }
    printf("\n");
    print_mat_hex(M,nbar,nbar);
    for(int i=0; i<16; i++)
    {
        printf("%02x ", up[i]);
    }
    printf("\n");

    printf("== Pack/Unpack \n");
    uint16_t M1[2]={0xabcd, 0x1122};
    uint8_t packu[4]={0, };
    uint16_t M2[2]={0, };

    Pack(packu,M1,2);
    for(int i=0; i<4; i++)
    {
        printf("%02x ", packu[i]);
    }
    printf("\n");
    Unpack(M2,2,packu);
    print_mat_hex(M2,1,2);

}


void test_kem()
{
    uint8_t pk[PUBLIC_KEYLEN]={0,};
    uint8_t sk[SECRET_KEYLEN]={0,};
    uint8_t ct[CIPHERTEXT_LEN]={0,};
    uint8_t ss1[SHARED_SECRET_LEN]={0,};
    uint8_t ss2[SHARED_SECRET_LEN]={0,};

    printf(" == Frodo KEM test \n");
    Frodo_keygen(sk,pk);
    Frodo_Encap(ss1,ct,pk);
    Frodo_Decap(ss2,ct,sk);

    printf("ss1: ");
    for(int i=0; i<SHARED_SECRET_LEN; i++)
    {
        printf("%02x ", ss1[i]);
    }
    printf("\n");

    printf("ss2: ");
    for(int i=0; i<SHARED_SECRET_LEN; i++)
    {
        printf("%02x ", ss2[i]);
    }
    printf("\n");

}

void main()
{
    // Gaussian sampler test
    Gaussian_test();
    // Matrix test
    matrix_test();
    //Basic Function test
    test_basic_func();
    //Frodp KEM test
    test_kem();

}
