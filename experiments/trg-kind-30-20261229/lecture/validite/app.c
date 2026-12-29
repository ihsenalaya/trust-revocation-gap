/* Services HTTP de laboratoire, hors du contrôleur. */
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
static volatile sig_atomic_t draining;
static void drain(int sig){(void)sig;draining=1;}
static void serve(int fd){
 char b[4096]={0};
 while(!draining){
  ssize_t n=read(fd,b,sizeof(b)-1);
  if(n<=0)break;
  if(strncmp(b,"GET /",5))break;
#if MODE==1
  const char *reply="HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\npong";
#elif MODE==2
  /* Requête longue et fin du traitement en vol. */
  struct timespec t={.tv_sec=1};
  while(nanosleep(&t,&t)==-1 && errno==EINTR){}
  const char *reply="HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\ndone";
#else
  /* Petite charge de calcul déterministe portée par un descendant. */
  volatile unsigned state=1;
  for(unsigned i=0;i<500000;i++)state=1664525u*state+1013904223u;
  char reply[256];
  snprintf(reply,sizeof(reply),"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n%08x",state);
#endif
  ssize_t sent=write(fd,reply,strlen(reply));
  if(sent!=(ssize_t)strlen(reply)){close(fd);return;}
  if(MODE!=2)break;
 }
 close(fd);
}
int main(int argc,char **argv){
 signal(SIGPIPE,SIG_IGN);
 struct sigaction sa={.sa_handler=drain};sigemptyset(&sa.sa_mask);
 if(sigaction(SIGTERM,&sa,NULL)<0)return 5;
 int s=socket(AF_INET,SOCK_STREAM,0);
 struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons(argc>1?atoi(argv[1]):8080),.sin_addr.s_addr=htonl(argc>1?INADDR_LOOPBACK:INADDR_ANY)};
 socklen_t len=sizeof(a);
 if(s<0||bind(s,(void*)&a,len)||listen(s,8)||getsockname(s,(void*)&a,&len))return 2;
 printf("%d\n",ntohs(a.sin_port));fflush(stdout);
 while(!draining){
  int fd=accept(s,NULL,NULL);
  if(fd<0){if(errno==EINTR)continue;return 3;}
#if MODE==3
  pid_t child=fork();if(child<0)return 4;
  if(!child){close(s);serve(fd);_exit(0);}
  close(fd);while(waitpid(child,NULL,0)<0&&errno==EINTR){}
#else
  serve(fd);
#endif
 }
 close(s);return 0;
}
