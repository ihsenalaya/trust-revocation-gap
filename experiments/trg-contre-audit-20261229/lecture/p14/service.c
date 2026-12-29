/* Variante instrumentale issue de validite/app.c, version 3.0.
 * Même écoute et même charge du descendant, identité du Pod + défi par opération.
 * Aucun accès à une ressource externe ou à une donnée fournie par le client hors défi.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <time.h>
#include <sys/time.h>
static volatile sig_atomic_t draining;
static void drain(int sig){(void)sig;draining=1;}
static const char *uid;
static unsigned mode;
static unsigned long long cpu_ns(void){
 struct timespec t={0};
 if(clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&t))return 0;
 return (unsigned long long)t.tv_sec*1000000000+t.tv_nsec;
}
static unsigned long long started(void){
 char b[2048];
 FILE *f=fopen("/proc/self/stat","r");
 if(!f)return 0;
 int ok=fgets(b,sizeof b,f)!=NULL;fclose(f);
 if(!ok)return 0;
 char *p=strrchr(b,')'),*ctx=NULL;
 if(!p)return 0;
 p=strtok_r(p+1," ",&ctx);
 for(unsigned i=3;i<22&&p;i++)p=strtok_r(NULL," ",&ctx);
 return p?strtoull(p,NULL,10):0;
}
static int all(int fd,const char *b,size_t n){
 while(n){
  ssize_t m=write(fd,b,n);
  if(m<0&&errno==EINTR)continue;
  if(m<=0)return -1;
  b+=m;n-=(size_t)m;
 }
 return 0;
}
static void serve(int fd){
 const unsigned long long birth=started();
 struct timeval timeout={.tv_sec=3};
 if(!birth||setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof timeout)||
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof timeout)){close(fd);return;}
 for(unsigned seq=1;seq<=1024&&!draining;seq++){
  char b[512]={0};
  size_t used=0;
  while(!strstr(b,"\r\n\r\n")&&used<sizeof(b)-1){
   ssize_t n=read(fd,b+used,sizeof(b)-1-used);
   if(n<=0)goto done;
   used+=(size_t)n;
  }
  /* Entrée fermée, une seule requête à la fois, aucun chemin libre. */
  if(used!=strlen(b)||strncmp(b,"GET /op/",8)||strspn(b+8,"0123456789abcdef")!=16||
     strcmp(b+24," HTTP/1.1\r\nHost: lab\r\n\r\n"))break;
  b[24]=0;
  unsigned long long code=strtoull(b+8,NULL,16),begin=cpu_ns();
  if(mode==2){
   struct timespec t={.tv_sec=1};
   while(nanosleep(&t,&t)==-1 && errno==EINTR){}
  }
  volatile unsigned state=(unsigned)(code^(code>>32));
  for(unsigned i=0;i<(mode==3?500000u:1024u);i++)state=1664525u*state+1013904223u;
  unsigned long long end=cpu_ns();
  char body[256],reply[512];
  int n=snprintf(body,sizeof body,"%s %s %08x %u %u %d %d %llu %llu",
    uid,b+8,state,mode,seq,getpid(),getppid(),birth,begin&&end>=begin?end-begin:0);
  if(n<=0||n>=(int)sizeof body)break;
  int m=snprintf(reply,sizeof reply,"HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n%s",
     n,mode==2&&!draining?"keep-alive":"close",body);
  if(m<=0||m>=(int)sizeof reply||all(fd,reply,(size_t)m)||mode!=2)break;
 }
done:
 close(fd);
}
int main(int argc,char **argv){
 uid=getenv("POD_UID");
 if(!uid||strlen(uid)!=36||strspn(uid,"0123456789abcdef-")!=36)return 6;
 if(argc!=3&&argc!=4)return 7;
 if(strlen(argv[1])!=1||argv[1][0]<'1'||argv[1][0]>'3')return 7;
 mode=(unsigned)(argv[1][0]-'0');
 signal(SIGPIPE,SIG_IGN);
 struct sigaction sa={.sa_handler=drain};sigemptyset(&sa.sa_mask);
 if(!strcmp(argv[2],"drain")){if(sigaction(SIGTERM,&sa,NULL)<0)return 5;}
 else if(strcmp(argv[2],"default"))return 7;
 if(argc==4&&strcmp(argv[3],"local"))return 7;
 int s=socket(AF_INET,SOCK_STREAM,0);
 struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(argc==4?0:8080),
                      .sin_addr.s_addr=htonl(argc==4?INADDR_LOOPBACK:INADDR_ANY)};
 socklen_t len=sizeof(a);
 if(s<0||bind(s,(void*)&a,len)||listen(s,8)||getsockname(s,(void*)&a,&len))return 2;
 printf("%d\n",ntohs(a.sin_port));fflush(stdout);
 while(!draining){
  int fd=accept(s,NULL,NULL);
  if(fd<0){if(errno==EINTR)continue;return 3;}
  if(mode==3){
   pid_t child=fork();if(child<0)return 4;
   if(!child){close(s);serve(fd);_exit(0);}
   close(fd);while(waitpid(child,NULL,0)<0&&errno==EINTR){}
  }else serve(fd);
 }
 close(s);return 0;
}
