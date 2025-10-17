#include "param.h"
#include "types.h"
#include "memlayout.h"
#include "elf.h"
#include "riscv.h"
#include "defs.h"
#include "spinlock.h"
#include "proc.h"
#include "fs.h"
#include "sleeplock.h"
#include "file.h"
#include "stat.h"

/*
 * the kernel's page table.
 */
pagetable_t kernel_pagetable;

extern char etext[];  // kernel.ld sets this to end of kernel code.

extern char trampoline[]; // trampoline.S

// Make a direct-map page table for the kernel.
pagetable_t
kvmmake(void)
{
  pagetable_t kpgtbl;

  kpgtbl = (pagetable_t) kalloc();
  memset(kpgtbl, 0, PGSIZE);

  // uart registers
  kvmmap(kpgtbl, UART0, UART0, PGSIZE, PTE_R | PTE_W);

  // virtio mmio disk interface
  kvmmap(kpgtbl, VIRTIO0, VIRTIO0, PGSIZE, PTE_R | PTE_W);

  // PLIC
  kvmmap(kpgtbl, PLIC, PLIC, 0x4000000, PTE_R | PTE_W);

  // map kernel text executable and read-only.
  kvmmap(kpgtbl, KERNBASE, KERNBASE, (uint64)etext-KERNBASE, PTE_R | PTE_X);

  // map kernel data and the physical RAM we'll make use of.
  kvmmap(kpgtbl, (uint64)etext, (uint64)etext, PHYSTOP-(uint64)etext, PTE_R | PTE_W);

  // map the trampoline for trap entry/exit to
  // the highest virtual address in the kernel.
  kvmmap(kpgtbl, TRAMPOLINE, (uint64)trampoline, PGSIZE, PTE_R | PTE_X);

  // allocate and map a kernel stack for each process.
  proc_mapstacks(kpgtbl);
  
  return kpgtbl;
}

// add a mapping to the kernel page table.
// only used when booting.
// does not flush TLB or enable paging.
void
kvmmap(pagetable_t kpgtbl, uint64 va, uint64 pa, uint64 sz, int perm)
{
  if(mappages(kpgtbl, va, sz, pa, perm) != 0)
    panic("kvmmap");
}

// Initialize the kernel_pagetable, shared by all CPUs.
void
kvminit(void)
{
  kernel_pagetable = kvmmake();
}

// Switch the current CPU's h/w page table register to
// the kernel's page table, and enable paging.
void
kvminithart()
{
  // wait for any previous writes to the page table memory to finish.
  sfence_vma();

  w_satp(MAKE_SATP(kernel_pagetable));

  // flush stale entries from the TLB.
  sfence_vma();
}

// Return the address of the PTE in page table pagetable
// that corresponds to virtual address va.  If alloc!=0,
// create any required page-table pages.
//
// The risc-v Sv39 scheme has three levels of page-table
// pages. A page-table page contains 512 64-bit PTEs.
// A 64-bit virtual address is split into five fields:
//   39..63 -- must be zero.
//   30..38 -- 9 bits of level-2 index.
//   21..29 -- 9 bits of level-1 index.
//   12..20 -- 9 bits of level-0 index.
//    0..11 -- 12 bits of byte offset within the page.
pte_t *
walk(pagetable_t pagetable, uint64 va, int alloc)
{
  if(va >= MAXVA)
    panic("walk");

  for(int level = 2; level > 0; level--) {
    pte_t *pte = &pagetable[PX(level, va)];
    if(*pte & PTE_V) {
      pagetable = (pagetable_t)PTE2PA(*pte);
    } else {
      if(!alloc || (pagetable = (pde_t*)kalloc()) == 0)
        return 0;
      memset(pagetable, 0, PGSIZE);
      *pte = PA2PTE(pagetable) | PTE_V;
    }
  }
  return &pagetable[PX(0, va)];
}

// Look up a virtual address, return the physical address,
// or 0 if not mapped.
// Can only be used to look up user pages.
uint64
walkaddr(pagetable_t pagetable, uint64 va)
{
  pte_t *pte;
  uint64 pa;

  if(va >= MAXVA)
    return 0;

  pte = walk(pagetable, va, 0);
  if(pte == 0)
    return 0;
  if((*pte & PTE_V) == 0)
    return 0;
  if((*pte & PTE_U) == 0)
    return 0;
  pa = PTE2PA(*pte);
  return pa;
}

// Create PTEs for virtual addresses starting at va that refer to
// physical addresses starting at pa.
// va and size MUST be page-aligned.
// Returns 0 on success, -1 if walk() couldn't
// allocate a needed page-table page.
int
mappages(pagetable_t pagetable, uint64 va, uint64 size, uint64 pa, int perm)
{
  uint64 a, last;
  pte_t *pte;

  if((va % PGSIZE) != 0)
    panic("mappages: va not aligned");

  if((size % PGSIZE) != 0)
    panic("mappages: size not aligned");

  if(size == 0)
    panic("mappages: size");
  
  a = va;
  last = va + size - PGSIZE;
  for(;;){
    if((pte = walk(pagetable, a, 1)) == 0)
      return -1;
    if(*pte & PTE_V)
      panic("mappages: remap");
    *pte = PA2PTE(pa) | perm | PTE_V;
    if(a == last)
      break;
    a += PGSIZE;
    pa += PGSIZE;
  }
  return 0;
}

// create an empty user page table.
// returns 0 if out of memory.
pagetable_t
uvmcreate()
{
  pagetable_t pagetable;
  pagetable = (pagetable_t) kalloc();
  if(pagetable == 0)
    return 0;
  memset(pagetable, 0, PGSIZE);
  return pagetable;
}

// Remove npages of mappings starting from va. va must be
// page-aligned. It's OK if the mappings don't exist.
// Optionally free the physical memory.
void
uvmunmap(pagetable_t pagetable, uint64 va, uint64 npages, int do_free)
{
  uint64 a;
  pte_t *pte;
  struct proc *p = myproc();

  if((va % PGSIZE) != 0)
    panic("uvmunmap: not aligned");

  for(a = va; a < va + npages*PGSIZE; a += PGSIZE){
    if((pte = walk(pagetable, a, 0)) == 0) // leaf page table entry allocated?
      continue;   
    if((*pte & PTE_V) == 0)  // has physical page been allocated?
      continue;
    if(do_free){
      uint64 pa = PTE2PA(*pte);
      kfree((void*)pa);
      // Remove from resident set if this is a user process
      if(p && p->pagetable == pagetable) {
        remove_resident_page(p, a);
      }
    }
    *pte = 0;
  }
}

// Allocate PTEs and physical memory to grow a process from oldsz to
// newsz, which need not be page aligned.  Returns new size or 0 on error.
uint64
uvmalloc(pagetable_t pagetable, uint64 oldsz, uint64 newsz, int xperm)
{
  char *mem;
  uint64 a;

  if(newsz < oldsz)
    return oldsz;

  oldsz = PGROUNDUP(oldsz);
  for(a = oldsz; a < newsz; a += PGSIZE){
    mem = kalloc();
    if(mem == 0){
      uvmdealloc(pagetable, a, oldsz);
      return 0;
    }
    memset(mem, 0, PGSIZE);
    if(mappages(pagetable, a, PGSIZE, (uint64)mem, PTE_R|PTE_U|xperm) != 0){
      kfree(mem);
      uvmdealloc(pagetable, a, oldsz);
      return 0;
    }
  }
  return newsz;
}

// Deallocate user pages to bring the process size from oldsz to
// newsz.  oldsz and newsz need not be page-aligned, nor does newsz
// need to be less than oldsz.  oldsz can be larger than the actual
// process size.  Returns the new process size.
uint64
uvmdealloc(pagetable_t pagetable, uint64 oldsz, uint64 newsz)
{
  if(newsz >= oldsz)
    return oldsz;

  if(PGROUNDUP(newsz) < PGROUNDUP(oldsz)){
    int npages = (PGROUNDUP(oldsz) - PGROUNDUP(newsz)) / PGSIZE;
    uvmunmap(pagetable, PGROUNDUP(newsz), npages, 1);
  }

  return newsz;
}

// Recursively free page-table pages.
// All leaf mappings must already have been removed.
void
freewalk(pagetable_t pagetable)
{
  // there are 2^9 = 512 PTEs in a page table.
  for(int i = 0; i < 512; i++){
    pte_t pte = pagetable[i];
    if((pte & PTE_V) && (pte & (PTE_R|PTE_W|PTE_X)) == 0){
      // this PTE points to a lower-level page table.
      uint64 child = PTE2PA(pte);
      freewalk((pagetable_t)child);
      pagetable[i] = 0;
    } else if(pte & PTE_V){
      panic("freewalk: leaf");
    }
  }
  kfree((void*)pagetable);
}

// Free user memory pages,
// then free page-table pages.
void
uvmfree(pagetable_t pagetable, uint64 sz)
{
  if(sz > 0)
    uvmunmap(pagetable, 0, PGROUNDUP(sz)/PGSIZE, 1);
  freewalk(pagetable);
}

// Given a parent process's page table, copy
// its memory into a child's page table.
// Copies both the page table and the
// physical memory.
// returns 0 on success, -1 on failure.
// frees any allocated pages on failure.
int
uvmcopy(pagetable_t old, pagetable_t new, uint64 sz)
{
  pte_t *pte;
  uint64 pa, i;
  uint flags;
  char *mem;

  for(i = 0; i < sz; i += PGSIZE){
    if((pte = walk(old, i, 0)) == 0)
      continue;   // page table entry hasn't been allocated
    if((*pte & PTE_V) == 0)
      continue;   // physical page hasn't been allocated
    pa = PTE2PA(*pte);
    flags = PTE_FLAGS(*pte);
    if((mem = kalloc()) == 0)
      goto err;
    memmove(mem, (char*)pa, PGSIZE);
    if(mappages(new, i, PGSIZE, (uint64)mem, flags) != 0){
      kfree(mem);
      goto err;
    }
  }
  return 0;

 err:
  uvmunmap(new, 0, i / PGSIZE, 1);
  return -1;
}

// mark a PTE invalid for user access.
// used by exec for the user stack guard page.
void
uvmclear(pagetable_t pagetable, uint64 va)
{
  pte_t *pte;
  
  pte = walk(pagetable, va, 0);
  if(pte == 0)
    panic("uvmclear");
  *pte &= ~PTE_U;
}

// Copy from kernel to user.
// Copy len bytes from src to virtual address dstva in a given page table.
// Return 0 on success, -1 on error.
int
copyout(pagetable_t pagetable, uint64 dstva, char *src, uint64 len)
{
  uint64 n, va0, pa0;
  pte_t *pte;

  while(len > 0){
    va0 = PGROUNDDOWN(dstva);
    if(va0 >= MAXVA)
      return -1;
  
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      if((pa0 = vmfault(pagetable, va0, 0, 0)) == 0) {
        return -1;
      }
    }

    pte = walk(pagetable, va0, 0);
    // forbid copyout over read-only user text pages.
    if((*pte & PTE_W) == 0)
      return -1;
      
    n = PGSIZE - (dstva - va0);
    if(n > len)
      n = len;
    memmove((void *)(pa0 + (dstva - va0)), src, n);

    len -= n;
    src += n;
    dstva = va0 + PGSIZE;
  }
  return 0;
}

// Copy from user to kernel.
// Copy len bytes to dst from virtual address srcva in a given page table.
// Return 0 on success, -1 on error.
int
copyin(pagetable_t pagetable, char *dst, uint64 srcva, uint64 len)
{
  uint64 n, va0, pa0;

  while(len > 0){
    va0 = PGROUNDDOWN(srcva);
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      if((pa0 = vmfault(pagetable, va0, 0, 0)) == 0) {
        return -1;
      }
    }
    n = PGSIZE - (srcva - va0);
    if(n > len)
      n = len;
    memmove(dst, (void *)(pa0 + (srcva - va0)), n);

    len -= n;
    dst += n;
    srcva = va0 + PGSIZE;
  }
  return 0;
}

// Copy a null-terminated string from user to kernel.
// Copy bytes to dst from virtual address srcva in a given page table,
// until a '\0', or max.
// Return 0 on success, -1 on error.
int
copyinstr(pagetable_t pagetable, char *dst, uint64 srcva, uint64 max)
{
  uint64 n, va0, pa0;
  int got_null = 0;

  while(got_null == 0 && max > 0){
    va0 = PGROUNDDOWN(srcva);
    pa0 = walkaddr(pagetable, va0);
    if(pa0 == 0) {
      if((pa0 = vmfault(pagetable, va0, 0, 0)) == 0) {
        return -1;
      }
    }
    n = PGSIZE - (srcva - va0);
    if(n > max)
      n = max;

    char *p = (char *) (pa0 + (srcva - va0));
    while(n > 0){
      if(*p == '\0'){
        *dst = '\0';
        got_null = 1;
        break;
      } else {
        *dst = *p;
      }
      --n;
      --max;
      p++;
      dst++;
    }

    srcva = va0 + PGSIZE;
  }
  if(got_null){
    return 0;
  } else {
    return -1;
  }
}

// allocate and map user memory if process is referencing a page
// that was lazily allocated in sys_sbrk() or demand-loaded from exec.
// returns 0 if va is invalid or already mapped, or if
// out of physical memory, and physical address if successful.
// kill_on_invalid: if 1, kill process on invalid access; if 0, just return 0
uint64
vmfault(pagetable_t pagetable, uint64 va, int write_access, int kill_on_invalid)
{
  uint64 mem;
  struct proc *p = myproc();
  uint64 va_page = PGROUNDDOWN(va);
  int i, perm;
  int in_swap = 0;
  
  // Check if address is valid (not in kernel space, not beyond MAXVA)
  if(va_page >= MAXVA) {
    printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=invalid\n",
           p->pid, va_page, write_access ? "write" : "read");
    if(kill_on_invalid) {
      printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n",
             p->pid, va_page, write_access ? "write" : "read");
      setkilled(p);
    }
    return 0;
  }
  
  // Check if already mapped
  if(ismapped(pagetable, va_page)) {
    return 0;
  }
  
  // Check if page is in swap
  for(i = 0; i < MAXSWAP; i++) {
    if(p->swap_slots[i].used && p->swap_slots[i].va == va_page) {
      in_swap = 1;
      break;
    }
  }
  
  if(in_swap) {
    // Page is in swap - load it back
    printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=swap\n",
           p->pid, va_page, write_access ? "write" : "read");
    
    mem = (uint64) kalloc_with_replacement();
    if(mem == 0) {
      if(kill_on_invalid) {
        printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", 
               p->pid, va_page, write_access ? "write" : "read");
        setkilled(p);
      }
      return 0;
    }
    
    // Load from swap
    if(swap_in_page(p, va_page, mem) < 0) {
      kfree((void *)mem);
      if(kill_on_invalid) {
        printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n",
               p->pid, va_page, write_access ? "write" : "read");
        setkilled(p);
      }
      return 0;
    }
    
    // Map with appropriate permissions (assume RW for now)
    if(mappages(pagetable, va_page, PGSIZE, mem, PTE_W|PTE_U|PTE_R) != 0) {
      kfree((void *)mem);
      return 0;
    }
    
    // Track in resident set
    if(add_resident_page(p, va_page, p->page_sequence) < 0) {
      // Failed to add to resident set - process is being killed
      kfree((void *)mem);
      return 0;
    }
    printf("[pid %d] RESIDENT va=0x%lx seq=%d\n",
           p->pid, va_page, p->page_sequence);
    p->page_sequence++;
    
    return mem;
  }
  
  // Check if address is in text/data segment
  for(i = 0; i < p->num_segments; i++) {
    uint64 seg_start = p->segments[i].vaddr;
    uint64 seg_end = seg_start + p->segments[i].memsz;
    
    if(va_page >= seg_start && va_page < seg_end) {
      // This is a text/data segment page - load from executable
      printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=exec\n", 
             p->pid, va_page, write_access ? "write" : "read");
      
      mem = (uint64) kalloc_with_replacement();
      if(mem == 0) {
        if(kill_on_invalid) {
          printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", 
                 p->pid, va_page, write_access ? "write" : "read");
          setkilled(p);
        }
        return 0;
      }
      memset((void *)mem, 0, PGSIZE);
      
      // Calculate how much to load from file
      uint64 offset_in_seg = va_page - seg_start;
      uint64 file_offset = p->segments[i].offset + offset_in_seg;
      uint64 to_read = PGSIZE;
      
      // Don't read past the file size
      if(offset_in_seg < p->segments[i].filesz) {
        if(offset_in_seg + PGSIZE > p->segments[i].filesz) {
          to_read = p->segments[i].filesz - offset_in_seg;
        }
        
        // Load from executable file
        ilock(p->exec_inode);
        if(readi(p->exec_inode, 0, mem, file_offset, to_read) != to_read) {
          iunlock(p->exec_inode);
          kfree((void *)mem);
          if(kill_on_invalid) {
            printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", 
                   p->pid, va_page, write_access ? "write" : "read");
            setkilled(p);
          }
          return 0;
        }
        iunlock(p->exec_inode);
        
        printf("[pid %d] LOADEXEC va=0x%lx\n", p->pid, va_page);
      }
      
      // Set permissions based on segment flags
      perm = PTE_U;
      if(p->segments[i].flags & ELF_PROG_FLAG_READ)
        perm |= PTE_R;
      if(p->segments[i].flags & ELF_PROG_FLAG_WRITE)
        perm |= PTE_W;
      if(p->segments[i].flags & ELF_PROG_FLAG_EXEC)
        perm |= PTE_X;
      
      if(mappages(pagetable, va_page, PGSIZE, mem, perm) != 0) {
        kfree((void *)mem);
        return 0;
      }
      
      // Track in resident set
      if(add_resident_page(p, va_page, p->page_sequence) < 0) {
        // Failed to add to resident set - process is being killed
        kfree((void *)mem);
        return 0;
      }
      printf("[pid %d] RESIDENT va=0x%lx seq=%d\n", 
             p->pid, va_page, p->page_sequence);
      p->page_sequence++;
      
      return mem;
    }
  }
  
  // Check if address is in heap (between heap_start and stack_bottom, or beyond stack if sz grew)
  // After sbrk, heap can extend beyond the original stack_bottom
  if(va_page >= p->heap_start && va_page < p->sz) {
    // Skip if this is in the stack region
    uint64 stack_top = p->stack_bottom + USERSTACK * PGSIZE;
    if(va_page >= p->stack_bottom && va_page < stack_top) {
      // This is in the stack region, not heap - will be handled below
    } else {
      // This is a heap page - allocate zero-filled
      printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=heap\n",
             p->pid, va_page, write_access ? "write" : "read");
      
      mem = (uint64) kalloc_with_replacement();
      if(mem == 0) {
        if(kill_on_invalid) {
          printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", 
                 p->pid, va_page, write_access ? "write" : "read");
          setkilled(p);
        }
        return 0;
      }
      memset((void *)mem, 0, PGSIZE);
      
      printf("[pid %d] ALLOC va=0x%lx\n", p->pid, va_page);
      
      if(mappages(pagetable, va_page, PGSIZE, mem, PTE_W|PTE_U|PTE_R) != 0) {
        kfree((void *)mem);
        return 0;
      }
      
      // Track in resident set
      if(add_resident_page(p, va_page, p->page_sequence) < 0) {
        // Failed to add to resident set - process is being killed
        kfree((void *)mem);
        return 0;
      }
      printf("[pid %d] RESIDENT va=0x%lx seq=%d\n",
             p->pid, va_page, p->page_sequence);
      p->page_sequence++;
      
      return mem;
    }
  }
  // Check if address is within or near the stack region
  // Stack grows downward from stack_bottom upward
  uint64 sp = p->trapframe->sp;
  uint64 stack_top = p->stack_bottom + USERSTACK * PGSIZE;
  
  // Allow access to already-allocated stack pages or one page below sp for growth
  if(va_page >= p->stack_bottom - PGSIZE && va_page < stack_top && va_page <= sp) {
    // This is a stack growth page - allocate zero-filled
    printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=stack\n",
           p->pid, va_page, write_access ? "write" : "read");
    
    mem = (uint64) kalloc_with_replacement();
    if(mem == 0) {
      if(kill_on_invalid) {
        printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n", 
               p->pid, va_page, write_access ? "write" : "read");
        setkilled(p);
      }
      return 0;
    }
    memset((void *)mem, 0, PGSIZE);
    
    printf("[pid %d] ALLOC va=0x%lx\n", p->pid, va_page);
    
    if(mappages(pagetable, va_page, PGSIZE, mem, PTE_W|PTE_U|PTE_R) != 0) {
      kfree((void *)mem);
      return 0;
    }
    
    // Update stack bottom if we're growing downward
    if(va_page < p->stack_bottom)
      p->stack_bottom = va_page;
    
    // Track in resident set
    if(add_resident_page(p, va_page, p->page_sequence) < 0) {
        // Failed to add to resident set - process is being killed
        kfree((void *)mem);
        return 0;
    }
    printf("[pid %d] RESIDENT va=0x%lx seq=%d\n",
           p->pid, va_page, p->page_sequence);
    p->page_sequence++;
    
    return mem;
  }
  
  // Invalid address - terminate process
  /*printf("[pid %d] PAGEFAULT va=0x%lx access=%s cause=invalid\n",
         p->pid, va_page, write_access ? "write" : "read");*/
  if(kill_on_invalid) {
    printf("[pid %d] KILL invalid-access va=0x%lx access=%s\n",
           p->pid, va_page, write_access ? "write" : "read");
    setkilled(p);
  }
  return 0;
}

int
ismapped(pagetable_t pagetable, uint64 va)
{
  pte_t *pte = walk(pagetable, va, 0);
  if (pte == 0) {
    return 0;
  }
  if (*pte & PTE_V){
    return 1;
  }
  return 0;
}

// Add a page to the resident set
int
add_resident_page(struct proc *p, uint64 va, int seq)
{
  int i;
  // Find an empty slot
  for(i = 0; i < MAXRESIDENT; i++) {
    if(!p->resident[i].valid) {
      p->resident[i].va = va;
      p->resident[i].seq = seq;
      p->resident[i].valid = 1;
      p->num_resident++;
      return 0;
    }
  }
  
  // Resident set is full - need to evict a page using FIFO
  uint64 victim_va = find_victim_page(p, 0);
  if(victim_va == 0) {
    panic("add_resident_page: resident set full but no victim found");
  }
  
  printf("[pid %d] REPLACE va=0x%lx with va=0x%lx\n", p->pid, victim_va, va);
  
  // Evict the victim page
  if(evict_page(p, victim_va) < 0) {
    // Eviction failed (likely swap full) - process is killed, don't proceed
    return -1;
  }
  
  // Now add the new page (there should be a free slot)
  for(i = 0; i < MAXRESIDENT; i++) {
    if(!p->resident[i].valid) {
      p->resident[i].va = va;
      p->resident[i].seq = seq;
      p->resident[i].valid = 1;
      p->num_resident++;
      return 0;
    }
  }
  
  panic("add_resident_page: no free slot after eviction");
}

// Remove a page from the resident set
void
remove_resident_page(struct proc *p, uint64 va)
{
  int i;
  for(i = 0; i < MAXRESIDENT; i++) {
    if(p->resident[i].valid && p->resident[i].va == va) {
      p->resident[i].valid = 0;
      p->num_resident--;
      return;
    }
  }
}

// Find the oldest (smallest seq number) resident page for FIFO replacement
uint64
find_victim_page(struct proc *p, int *victim_seq)
{
  int i;
  int min_seq = -1;
  uint64 victim_va = 0;
  
  for(i = 0; i < MAXRESIDENT; i++) {
    if(p->resident[i].valid) {
      if(min_seq == -1 || p->resident[i].seq < min_seq) {
        min_seq = p->resident[i].seq;
        victim_va = p->resident[i].va;
      }
    }
  }
  
  if(victim_seq)
    *victim_seq = min_seq;
  
  return victim_va;
}

// Evict a page from memory
int
evict_page(struct proc *p, uint64 va)
{
  pte_t *pte;
  uint64 pa;
  int i, has_backing = 0;
  
  pte = walk(p->pagetable, va, 0);
  if(pte == 0 || !(*pte & PTE_V)) {
    return -1;  // Page not mapped
  }
  
  pa = PTE2PA(*pte);
  
  // Check if page is dirty (written to)
  int dirty = (*pte & PTE_D);
  
  // Check if page has a backing copy in executable
  for(i = 0; i < p->num_segments; i++) {
    uint64 seg_start = p->segments[i].vaddr;
    uint64 seg_end = seg_start + p->segments[i].memsz;
    
    if(va >= seg_start && va < seg_end) {
      // Check if within file-backed region
      uint64 offset_in_seg = va - seg_start;
      if(offset_in_seg < p->segments[i].filesz) {
        has_backing = 1;
        break;
      }
    }
  }
  
  // Determine if we need to swap out
  if(dirty || !has_backing) {
    // Page is dirty or has no backing - must swap out
    printf("[pid %d] EVICT  va=0x%lx state=dirty\n", p->pid, va);
    if(swap_out_page(p, va, pa) < 0) {
      // Swap failed - process will be terminated
      return -1;
    }
  } else {
    // Clean page with backing - can discard
    printf("[pid %d] EVICT  va=0x%lx state=clean\n", p->pid, va);
    printf("[pid %d] DISCARD va=0x%lx\n", p->pid, va);
  }
  
  // Free the physical page
  kfree((void*)pa);
  
  // Clear the PTE but keep the page table structure
  *pte = 0;
  
  // Remove from resident set
  remove_resident_page(p, va);
  
  return 0;
}

// Allocate memory with page replacement if necessary
void*
kalloc_with_replacement(void)
{
  void *mem;
  struct proc *p = myproc();
  
  // Try normal allocation first
  mem = kalloc();
  if(mem != 0) {
    return mem;
  }
  
  // Memory is full - need to do page replacement
  printf("[pid %d] MEMFULL\n", p->pid);
  
  // Check if process has any resident pages to evict
  if(p->num_resident == 0) {
    return 0;
  }
  
  // Find victim page using FIFO
  int victim_seq;
  uint64 victim_va = find_victim_page(p, &victim_seq);
  
  if(victim_va == 0) {
    return 0;
  }
  
  printf("[pid %d] VICTIM va=0x%lx seq=%d algo=FIFO\n", p->pid, victim_va, victim_seq);
  
  // Evict the victim page
  if(evict_page(p, victim_va) < 0) {
    return 0;
  }
  
  // Try allocation again
  mem = kalloc();
  if(mem == 0) {
    // Still failed - might need to evict more pages
    return 0;
  }
  
  return mem;
}

// Create swap file for process
int
create_swap_file(struct proc *p)
{
  char swap_name[32];
  struct inode *ip;
  
  // Generate unique swap file name using PID
  swap_name[0] = '/';
  swap_name[1] = 'p';
  swap_name[2] = 'g';
  swap_name[3] = 's';
  swap_name[4] = 'w';
  swap_name[5] = 'p';
  // Convert PID to string (5 digits, zero-padded)
  int pid_val = p->pid;
  for(int i = 10; i >= 6; i--) {
    swap_name[i] = '0' + (pid_val % 10);
    pid_val /= 10;
  }
  swap_name[11] = 0;
  
  begin_op();
  // Create the swap file
  ip = create(swap_name, T_FILE, 0, 0);
  if(ip == 0) {
    end_op();
    return -1;
  }
  
  // Allocate a file structure
  struct file *f = filealloc();
  if(f == 0) {
    iunlockput(ip);
    end_op();
    return -1;
  }
  
  f->type = FD_INODE;
  f->off = 0;
  f->ip = ip;
  f->readable = 1;
  f->writable = 1;
  iunlock(ip);
  end_op();
  
  p->swap_file = f;
  safestrcpy(p->swap_path, swap_name, sizeof(p->swap_path));
  
  return 0;
}

// Find a free swap slot
int
find_free_swap_slot(struct proc *p)
{
  // Maximum number of pages that can fit in a swap file
  // MAXFILE blocks * BSIZE bytes/block / PGSIZE bytes/page
  // = (NDIRECT + NINDIRECT) * BSIZE / PGSIZE
  // = (12 + 256) * 1024 / 4096 = 268 * 1024 / 4096 = 67
  int max_swap_pages = ((NDIRECT + NINDIRECT) * BSIZE) / PGSIZE;
  
  for(int i = 0; i < MAXSWAP && i < max_swap_pages; i++) {
    if(!p->swap_slots[i].used) {
      return i;
    }
  }
  return -1;  // No free slots
}

// Write a page to swap
int
swap_out_page(struct proc *p, uint64 va, uint64 pa)
{
  int slot = find_free_swap_slot(p);
  
  if(slot < 0) {
    printf("[pid %d] SWAPFULL\n", p->pid);
    printf("[pid %d] KILL swap-exhausted\n", p->pid);
    setkilled(p);
    return -1;
  }
  
  // Ensure swap file exists
  if(p->swap_file == 0) {
    if(create_swap_file(p) < 0) {
      printf("[pid %d] KILL swap-file-creation-failed\n", p->pid);
      setkilled(p);
      return -1;
    }
  }
  
  // Write page to swap file at the slot offset
  uint64 offset = slot * PGSIZE;
  
  begin_op();
  ilock(p->swap_file->ip);
  int n = writei(p->swap_file->ip, 0, pa, offset, PGSIZE);
  if(n != PGSIZE) {
    printf("[pid %d] SWAPOUT FAILED va=0x%lx slot=%d wrote=%d expected=%d\n", p->pid, va, slot, n, PGSIZE);
    printf("[pid %d] SWAPFULL\n", p->pid);
    printf("[pid %d] KILL swap-exhausted\n", p->pid);
    iunlock(p->swap_file->ip);
    end_op();
    setkilled(p);
    return -1;
  }
  iunlock(p->swap_file->ip);
  end_op();
  
  // Mark slot as used
  p->swap_slots[slot].used = 1;
  p->swap_slots[slot].va = va;
  p->num_swap_used++;
  
  printf("[pid %d] SWAPOUT va=0x%lx slot=%d\n", p->pid, va, slot);
  
  return slot;
}

// Read a page from swap
int
swap_in_page(struct proc *p, uint64 va, uint64 pa)
{
  int slot = -1;
  
  // Find the swap slot for this VA
  for(int i = 0; i < MAXSWAP; i++) {
    if(p->swap_slots[i].used && p->swap_slots[i].va == va) {
      slot = i;
      break;
    }
  }
  
  if(slot < 0) {
    return -1;  // Page not in swap
  }
  
  // Read page from swap file
  uint64 offset = slot * PGSIZE;
  
  begin_op();
  ilock(p->swap_file->ip);
  if(readi(p->swap_file->ip, 0, pa, offset, PGSIZE) != PGSIZE) {
    iunlock(p->swap_file->ip);
    end_op();
    return -1;
  }
  iunlock(p->swap_file->ip);
  end_op();
  
  // Free the swap slot
  p->swap_slots[slot].used = 0;
  p->swap_slots[slot].va = 0;
  p->num_swap_used--;
  
  printf("[SWAPIN] pid=%d va=0x%lx slot=%d\n", p->pid, va, slot);
  
  return 0;
}
