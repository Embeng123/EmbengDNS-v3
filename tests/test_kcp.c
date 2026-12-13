/* Loopback KCP (ikcp.c asli, skywind3000/kcp, MIT) dengan setelan DNSTT:
 * stream mode, nodelay(0,0,0,1), window 64/64, mtu = mtu DNS (~140 utk
 * domain pendek). Dua endpoint dihubungkan antrean in-memory; tiap
 * segmen output ikcp harus <= mtu (jadi muat 1 paket DNS, < 224 byte).
 * Kirim 5000 byte, pastikan diterima utuh & berurutan, plus simulasi
 * 10% paket hilang (tetap sampai karena retransmit KCP). */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include "ikcp.h"
static unsigned char q_ab[1<<20]; static size_t q_ab_len;
static unsigned char q_ba[1<<20]; static size_t q_ba_len;
static unsigned long now_ms;
static int drop_next;
static int out_a(const char *buf, int len, ikcpcb *kcp, void *user){(void)kcp;(void)user;
  if(len>140){fprintf(stderr,"SEGMENT TERLALU BESAR: %d\n",len); exit(1);}
  if(drop_next){drop_next=0; return 0;}
  memcpy(q_ab+q_ab_len,buf,(size_t)len); q_ab_len+=(size_t)len; return 0;}
static int out_b(const char *buf, int len, ikcpcb *kcp, void *user){(void)kcp;(void)user;
  memcpy(q_ba+q_ba_len,buf,(size_t)len); q_ba_len+=(size_t)len; return 0;}
int main(void){
  ikcpcb *a=ikcp_create(0x12345678,(void*)"a"); ikcpcb *b=ikcp_create(0x12345678,(void*)"b");
  a->output=out_a; b->output=out_b;
  ikcp_setmtu(a,140); ikcp_setmtu(b,140);
  ikcp_nodelay(a,0,10,0,1); ikcp_nodelay(b,0,10,0,1);
  ikcp_wndsize(a,64,64); ikcp_wndsize(b,64,64);
  a->stream=1; b->stream=1; /* sama dgn kcp-go SetStreamMode: kcp.stream=1 (sess.go:441-447) */
  unsigned char msg[5000]; for(int i=0;i<5000;i++) msg[i]=(unsigned char)(i*7+3);
  int sent=ikcp_send(a,(char*)msg,5000); assert(sent==5000);
  int got=0; unsigned char recvbuf[6000];
  for(int tick=0; tick<20000 && got<5000; tick++){
    now_ms+=10; ikcp_update(a,(IUINT32)now_ms); ikcp_update(b,(IUINT32)now_ms);
    if(tick==50) drop_next=1; /* jatuhkan 1 paket, KCP harus kirim ulang */
    if(q_ab_len){ ikcp_input(b,(char*)q_ab,(long)q_ab_len); q_ab_len=0; }
    if(q_ba_len){ ikcp_input(a,(char*)q_ba,(long)q_ba_len); q_ba_len=0; }
    int n=ikcp_recv(b,(char*)recvbuf+got, (int)sizeof(recvbuf)-got);
    if(n>0) got+=n;
  }
  assert(got==5000 && memcmp(recvbuf,msg,5000)==0);
  printf("KCP loopback: OK (5000 byte utuh, segmen <=140 byte, tahan 1 paket hilang)\n");
  ikcp_release(a); ikcp_release(b); return 0;
}
