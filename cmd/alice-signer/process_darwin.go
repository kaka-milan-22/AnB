//go:build darwin && cgo

package main

/*
#include <libproc.h>
#include <stdlib.h>
#include <unistd.h>
#include <fcntl.h>
// Close unexpected inherited descriptors before loading any key. Leave
// CLOEXEC descriptors belonging to the Go runtime alone.
static int sanitize(void) {
 struct proc_fdinfo entries[1024];
 int n=proc_pidinfo(getpid(),PROC_PIDLISTFDS,0,entries,sizeof(entries));
 if(n<=0||n>=sizeof(entries))return 0;
 for(int i=0;i<n/sizeof(entries[0]);i++){
  int fd=entries[i].proc_fd;
  if(fd>=3 && fd<=5)fcntl(fd,F_SETFD,FD_CLOEXEC);
  if(fd>=6 && !(fcntl(fd,F_GETFD)&FD_CLOEXEC))close(fd);
 }
 return 1;
}
*/
import "C"

func secureProcess() bool { return C.sanitize() == 1 }
