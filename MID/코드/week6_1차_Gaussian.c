#include <stdio.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

uint16_t CDF_TABLE[13] = {4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767};
uint16_t CDF_TABLE_LEN = 13;

uint16_t GaussSampler(uint16_t r)
{
    uint16_t s=0;
    uint16_t sign = r&1;
    uint16_t rtmp = r>>1;

    for(int i=0; i<CDF_TABLE_LEN; i++)
    {
        s+=((CDF_TABLE[i]-rtmp)>>15);
        
    }
    s = s*((-1)^(sign));

    return s;
}
    
// error -> 수정
// warning -> 수정 x

// 1:22:42

void Gaussian_test()
{
    int test_loop = 10;
    uint16_t r;
    uint16_t out;
    for(int i=0; i<test_loop; i++)
    {
      r=((rand()&0xff)<<8)^(rand()&0xff); #?먮옒 rand瑜??곕㈃ ?덈릺?붾뜲 ?뚯뒪????
    }
}

void main()
{
   //Gaussian sampler test
}
