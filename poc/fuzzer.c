/* cJSON HEAD 대상 인-프로세스 변이 퍼저 (gcc + AddressSanitizer)
 * 소유권 정확히 처리. 넓은 API 표면 호출. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include "cJSON.h"
#include "cJSON_Utils.h"

static uint64_t rng = 0x12345678abcdefULL;
static uint64_t xrand(void){ rng ^= rng<<13; rng ^= rng>>7; rng ^= rng<<17; return rng; }

static const char *seeds[] = {
  "{\"a\":1,\"b\":[true,false,null,3.14,-2e10],\"c\":{\"d\":\"x\"}}",
  "[1,2,3,[4,[5,[6,[7]]]],{\"k\":\"v\\u00e9\"}]",
  "{\"op\":\"add\",\"path\":\"/a/b\",\"value\":[1,2]}",
  "\"a string with \\\" escapes \\n \\t \\\\ and \\uD834\\uDD1E\"",
  "{\"1\":1,",
  "12345678901234567890123456789012345678901234567890",
  "{\"arr\":[0,1,2,3,4,5,6,7,8,9],\"nested\":{\"x\":{\"y\":{\"z\":null}}}}",
};
#define NSEEDS (int)(sizeof(seeds)/sizeof(seeds[0]))

static void exercise(const char *buf, size_t len){
    /* 1) 길이 기반 파싱 (NUL 미보장 경로) */
    char *nb = (char*)malloc(len?len:1);
    if(nb){ memcpy(nb,buf,len);
        cJSON *j = cJSON_ParseWithLength(nb, len);
        if(j){
            char *p1 = cJSON_Print(j);            if(p1) free(p1);
            char *p2 = cJSON_PrintUnformatted(j); if(p2) free(p2);
            cJSON *dup = cJSON_Duplicate(j, 1);   if(dup) cJSON_Delete(dup);
            cJSON_Delete(j);
        }
        free(nb);
    }
    /* 2) NUL 종료 경로 + Minify + Utils(소유권 정확히) */
    char *z = (char*)malloc(len+1);
    if(z){ memcpy(z,buf,len); z[len]=0;
        cJSON *target = cJSON_Parse(z);
        cJSON *patch  = cJSON_Parse(z);
        if(target && patch){
            cJSON *merged = cJSONUtils_MergePatch(target, patch); /* 반환값이 소유자 */
            if(merged) cJSON_Delete(merged);
            cJSON_Delete(patch);                                   /* const patch 별도 해제 */
        } else { if(target)cJSON_Delete(target); if(patch)cJSON_Delete(patch); }

        cJSON *g1 = cJSON_Parse(z);
        cJSON *g2 = cJSON_Parse(z);
        if(g1 && g2){
            cJSON *patches = cJSONUtils_GeneratePatches(g1, g2);
            if(patches){
                cJSON *obj = cJSON_Parse(z);
                if(obj){ cJSONUtils_ApplyPatches(obj, patches); cJSON_Delete(obj); }
                cJSON_Delete(patches);
            }
        }
        if(g1) cJSON_Delete(g1);
        if(g2) cJSON_Delete(g2);

        char *mz = (char*)malloc(len+1);
        if(mz){ memcpy(mz,z,len+1); cJSON_Minify(mz); free(mz);} 
        free(z);
    }
}

static void mutate(const char *src, size_t slen, char *dst, size_t *dlen){
    size_t n = slen; if(n>500) n=500;
    memcpy(dst, src, n);
    int rounds = (int)(xrand()% 8)+1;
    for(int r=0;r<rounds && n>0;r++){
        uint64_t op = xrand()%5;
        size_t pos = (size_t)(xrand()% n);
        if(op==0) dst[pos] ^= (char)(xrand()&0xff);
        else if(op==1) dst[pos] = (char)(xrand()&0xff);
        else if(op==2){ const char*set="{}[]\":,\\0123456789eEtfn.-+ "; dst[pos]=set[xrand()%24]; }
        else if(op==3 && n<510){ memmove(dst+pos+1,dst+pos,n-pos); dst[pos]=(char)(xrand()&0xff); n++; }
        else if(op==4 && n>1){ memmove(dst+pos,dst+pos+1,n-pos-1); n--; }
    }
    *dlen = n;
}

int main(int argc, char**argv){
    long iters = (argc>1)? atol(argv[1]) : 2000000;
    if(argc>2) rng = strtoull(argv[2],0,16);
    char dst[1024];
    for(long i=0;i<iters;i++){
        const char *s = seeds[xrand()%NSEEDS];
        size_t dl=0;
        mutate(s, strlen(s), dst, &dl);
        exercise(dst, dl);
        if((i% 500000)==0) fprintf(stderr,"[iter %ld]\n", i);
    }
    fprintf(stderr,"DONE %ld iters, no crash\n", iters);
    return 0;
}
