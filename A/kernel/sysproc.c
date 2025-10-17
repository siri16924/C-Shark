#include "types.h"
#include "riscv.h"
#include "defs.h"
#include "param.h"
#include "memlayout.h"
#include "spinlock.h"
#include "proc.h"
#include "vm.h"
#include "memstat.h"

uint64
sys_exit(void)
{
  int n;
  argint(0, &n);
  kexit(n);
  return 0;  // not reached
}

uint64
sys_getpid(void)
{
  return myproc()->pid;
}

uint64
sys_fork(void)
{
  return kfork();
}

uint64
sys_wait(void)
{
  uint64 p;
  argaddr(0, &p);
  return kwait(p);
}

uint64
sys_sbrk(void)
{
  uint64 addr;
  int t;
  int n;

  argint(0, &n);
  argint(1, &t);
  addr = myproc()->sz;

  if(t == SBRK_EAGER || n < 0) {
    if(growproc(n) < 0) {
      return -1;
    }
  } else {
    // Lazily allocate memory for this process: increase its memory
    // size but don't allocate memory. If the processes uses the
    // memory, vmfault() will allocate it.
    if(addr + n < addr)
      return -1;
    myproc()->sz += n;
  }
  return addr;
}

uint64
sys_pause(void)
{
  int n;
  uint ticks0;

  argint(0, &n);
  if(n < 0)
    n = 0;
  acquire(&tickslock);
  ticks0 = ticks;
  while(ticks - ticks0 < n){
    if(killed(myproc())){
      release(&tickslock);
      return -1;
    }
    sleep(&ticks, &tickslock);
  }
  release(&tickslock);
  return 0;
}

uint64
sys_kill(void)
{
  int pid;

  argint(0, &pid);
  return kkill(pid);
}

// return how many clock tick interrupts have occurred
// since start.
uint64
sys_uptime(void)
{
  uint xticks;

  acquire(&tickslock);
  xticks = ticks;
  release(&tickslock);
  return xticks;
}

uint64
sys_memstat(void)
{
  uint64 addr;
  argaddr(0, &addr);
  
  struct proc *p = myproc();
  struct proc_mem_stat stat;
  
  // Fill in basic info
  stat.pid = p->pid;
  stat.next_fifo_seq = p->page_sequence;
  stat.num_resident_pages = p->num_resident;
  stat.num_swapped_pages = p->num_swap_used;
  
  // Calculate total pages from 0 to proc->sz
  stat.num_pages_total = PGROUNDUP(p->sz) / PGSIZE;
  
  // Fill in page info (up to MAX_PAGES_INFO)
  int page_idx = 0;
  for(uint64 va = 0; va < p->sz && page_idx < MAX_PAGES_INFO; va += PGSIZE) {
    stat.pages[page_idx].va = va;
    
    // Check if page is resident
    int found_resident = 0;
    for(int i = 0; i < MAXRESIDENT; i++) {
      if(p->resident[i].valid && p->resident[i].va == va) {
        stat.pages[page_idx].state = RESIDENT;
        stat.pages[page_idx].seq = p->resident[i].seq;
        found_resident = 1;
        
        // Check if dirty
        pte_t *pte = walk(p->pagetable, va, 0);
        if(pte && (*pte & PTE_V)) {
          stat.pages[page_idx].is_dirty = (*pte & PTE_D) ? 1 : 0;
        } else {
          stat.pages[page_idx].is_dirty = 0;
        }
        stat.pages[page_idx].swap_slot = -1;
        break;
      }
    }
    
    if(!found_resident) {
      // Check if page is swapped
      int found_swap = 0;
      for(int i = 0; i < MAXSWAP; i++) {
        if(p->swap_slots[i].used && p->swap_slots[i].va == va) {
          stat.pages[page_idx].state = SWAPPED;
          stat.pages[page_idx].swap_slot = i;
          stat.pages[page_idx].is_dirty = 1; // Swapped pages are dirty
          stat.pages[page_idx].seq = -1;
          found_swap = 1;
          break;
        }
      }
      
      if(!found_swap) {
        // Page is unmapped
        stat.pages[page_idx].state = UNMAPPED;
        stat.pages[page_idx].is_dirty = 0;
        stat.pages[page_idx].seq = -1;
        stat.pages[page_idx].swap_slot = -1;
      }
    }
    
    page_idx++;
  }
  
  // Copy to user space
  if(copyout(p->pagetable, addr, (char *)&stat, sizeof(stat)) < 0)
    return -1;
  
  return 0;
}
