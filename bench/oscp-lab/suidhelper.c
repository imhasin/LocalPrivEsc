/* Custom SUID helper that calls a program by relative name -> PATH hijack (a common
   pattern in public OSCP-style walkthroughs). Built only inside the throwaway lab image. */
#include <stdlib.h>
#include <unistd.h>
int main(void) { setuid(0); setgid(0); return system("service apache2 status"); }
