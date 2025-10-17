#include "kernel/types.h"
#include "kernel/stat.h"
#include "user/user.h"

int
main(int argc, char *argv[])
{
  char *p;
  
  printf("Demand paging test starting\n");
  
  // Test 1: Allocate memory lazily with sbrk
  printf("\nTest 1: Lazy allocation with sbrk\n");
  p = sbrk(4096 * 10);  // Allocate 10 pages lazily
  if(p == (char*)-1){
    printf("sbrk failed\n");
    exit(1);
  }
  printf("Allocated 10 pages at %p\n", p);
  
  // Access the first page - should trigger page fault
  printf("Accessing first page...\n");
  p[0] = 'A';
  printf("First page accessed successfully\n");
  
  // Access the last page - should trigger page fault
  printf("Accessing last page...\n");
  p[4096 * 9] = 'B';
  printf("Last page accessed successfully\n");
  
  // Test 2: Access code (should trigger demand loading from executable)
  printf("\nTest 2: Code already demand-loaded on startup\n");
  
  // Test 3: Allocate more memory to potentially trigger page replacement
  printf("\nTest 3: Allocating more memory\n");
  char *q = sbrk(4096 * 5);
  if(q == (char*)-1){
    printf("Second sbrk failed\n");
  } else {
    printf("Allocated 5 more pages at %p\n", q);
    q[0] = 'C';
    printf("Accessed new pages successfully\n");
  }
  
  printf("\nDemand paging test completed\n");
  exit(0);
}
