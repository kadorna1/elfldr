/* Copyright (C) 2024 John Törnblom

This program is free software; you can redistribute it and/or modify it
under the terms of the GNU General Public License as published by the
Free Software Foundation; either version 3, or (at your option) any
later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program; see the file COPYING. If not, see
<http://www.gnu.org/licenses/>.  */

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>

#include <sys/un.h>
#include <sys/user.h>
#include <sys/wait.h>

#include <ps5/kernel.h>
#include <ps5/iommu.h>

#include "elfldr.h"
#include "log.h"
#include "pt.h"


#ifndef IPV6_2292PKTOPTIONS
#define IPV6_2292PKTOPTIONS 25
#endif


/**
 * Convenient macros.
 **/
#define ROUND_PG(x) (((x) + (PAGE_SIZE - 1)) & ~(PAGE_SIZE - 1))
#define TRUNC_PG(x) ((x) & ~(PAGE_SIZE - 1))
#define PFLAGS(x)   ((((x) & PF_R) ? PROT_READ  : 0) | \
		     (((x) & PF_W) ? PROT_WRITE : 0) | \
		     (((x) & PF_X) ? PROT_EXEC  : 0))


/**
 * Context structure for the ELF loader.
 **/
typedef struct elfldr_ctx {
  const uint8_t* elf;
  pid_t pid;

  intptr_t base_addr;
  size_t   base_size;
  void*    base_mirror;
} elfldr_ctx_t;


/**
 * Absolute path to the SceSpZeroConf eboot.
 **/
static const char* SceSpZeroConf = "/system/vsh/app/NPXS40112/eboot.bin";


#ifdef ETAHEN_STARTUP_TRACE
#define ELFLDR_TRACE_PATH "/data/etaHEN/startup.trace"
static void
elfldr_trace(const char* stage, pid_t pid, long result, int error) {
  char record[176];
  int length = snprintf(record, sizeof(record),
                        "%s pid=%ld rc=%ld errno=%d\n",
                        stage, (long)pid, result, error);
  if(length <= 0 || (size_t)length >= sizeof(record)) {
    return;
  }

  int fd = open(ELFLDR_TRACE_PATH, O_WRONLY | O_CREAT | O_APPEND, 0666);
  if(fd < 0) {
    return;
  }
  (void)write(fd, record, (size_t)length);
  close(fd);
}
#else
#define elfldr_trace(stage, pid, result, error) ((void)0)
#endif


/**
 * Compatibility accessors for the PS5 Payload SDK v0.43 headers.
 *
 * v0.43 exports the underlying copy primitives and address constants, but
 * does not yet declare the target-id, security-flags, and utoken-flags
 * convenience wrappers added by later SDK revisions.
 */
static int
elfldr_kernel_compat_get_targetid(uint8_t* target_id) {
  return kernel_copyout(KERNEL_ADDRESS_TARGETID, target_id,
                        sizeof(*target_id));
}

static int
elfldr_kernel_compat_set_targetid(uint8_t target_id) {
  if(kernel_get_fw_version() < 0x7000000) {
    return kernel_copyin(&target_id, KERNEL_ADDRESS_TARGETID,
                         sizeof(target_id));
  }
  return kernel_iommu_copyin(&target_id, KERNEL_ADDRESS_TARGETID,
                             sizeof(target_id));
}

static int
elfldr_kernel_compat_get_secflags(uint32_t* sec_flags) {
  return kernel_copyout(KERNEL_ADDRESS_SECURITY_FLAGS, sec_flags,
                        sizeof(*sec_flags));
}

static int
elfldr_kernel_compat_set_secflags(uint32_t sec_flags) {
  if(kernel_get_fw_version() < 0x7000000) {
    return kernel_copyin(&sec_flags, KERNEL_ADDRESS_SECURITY_FLAGS,
                         sizeof(sec_flags));
  }
  return kernel_iommu_copyin(&sec_flags, KERNEL_ADDRESS_SECURITY_FLAGS,
                             sizeof(sec_flags));
}

static int
elfldr_kernel_compat_get_utokflags(uint8_t* utok_flags) {
  return kernel_copyout(KERNEL_ADDRESS_UTOKEN_FLAGS, utok_flags,
                        sizeof(*utok_flags));
}

static int
elfldr_kernel_compat_set_utokflags(uint8_t utok_flags) {
  if(kernel_get_fw_version() < 0x7000000) {
    return kernel_copyin(&utok_flags, KERNEL_ADDRESS_UTOKEN_FLAGS,
                         sizeof(utok_flags));
  }
  return kernel_iommu_copyin(&utok_flags, KERNEL_ADDRESS_UTOKEN_FLAGS,
                             sizeof(utok_flags));
}

/**
 * Enable the kernel flags required for ptrace operations.
 **/
int
elfldr_enable_debug_mode(void) {
  uint8_t qa_flags[16];
  uint32_t sec_flags;
  uint8_t utok_flags;
  uint8_t target_id;

  if(elfldr_kernel_compat_get_targetid(&target_id)) {
    elfldr_trace("ELFLDR_DEBUG_GET_TARGETID_FAILED", -1, -1, errno);
    return -1;
  }
  if(elfldr_kernel_compat_get_secflags(&sec_flags)) {
    elfldr_trace("ELFLDR_DEBUG_GET_SECFLAGS_FAILED", -1, -1, errno);
    return -1;
  }
  if(elfldr_kernel_compat_get_utokflags(&utok_flags)) {
    elfldr_trace("ELFLDR_DEBUG_GET_UTOKFLAGS_FAILED", -1, -1, errno);
    return -1;
  }
  if(kernel_get_qaflags(qa_flags)) {
    elfldr_trace("ELFLDR_DEBUG_GET_QAFLAGS_FAILED", -1, -1, errno);
    return -1;
  }

  if(target_id != 0x82 && elfldr_kernel_compat_set_targetid(0x82)) {
    elfldr_trace("ELFLDR_DEBUG_SET_TARGETID_FAILED", -1, -1, errno);
    return -1;
  }
  if((utok_flags & 0x01) != 0x01 &&
     elfldr_kernel_compat_set_utokflags(utok_flags | 0x01)) {
    elfldr_trace("ELFLDR_DEBUG_SET_UTOKFLAGS_FAILED", -1, -1, errno);
    return -1;
  }
  if((sec_flags & 0x14) != 0x14 &&
     elfldr_kernel_compat_set_secflags(sec_flags | 0x14)) {
    elfldr_trace("ELFLDR_DEBUG_SET_SECFLAGS_FAILED", -1, -1, errno);
    return -1;
  }
  if((qa_flags[1] & 0x03) != 0x03 || (qa_flags[2] & 0x01) != 0x01) {
    qa_flags[1] |= 0x03;
    qa_flags[2] |= 0x01;
    if(kernel_set_qaflags(qa_flags)) {
      elfldr_trace("ELFLDR_DEBUG_SET_QAFLAGS_FAILED", -1, -1, errno);
      return -1;
    }
  }

  elfldr_trace("ELFLDR_DEBUG_MODE_READY", -1, 0, 0);
  return 0;
}


/**
* Parse a R_X86_64_RELATIVE relocatable.
**/
static int
r_relative(elfldr_ctx_t *ctx, const Elf64_Rela* rela) {
  intptr_t* loc = ctx->base_mirror + rela->r_offset;
  intptr_t val = ctx->base_addr + rela->r_addend;

  *loc = val;

  return 0;
}


/**
 * Parse a PT_LOAD program header.
 **/
static int
data_load(elfldr_ctx_t *ctx, const Elf64_Phdr *phdr) {
  void* data = ctx->base_mirror + phdr->p_vaddr;

  if(!phdr->p_memsz) {
    return 0;
  }

  if(!phdr->p_filesz) {
    return 0;
  }

  memcpy(data, ctx->elf+phdr->p_offset, phdr->p_filesz);

  return 0;
}


int
elfldr_sanity_check(const uint8_t *elf, size_t elf_size) {
  const Elf64_Ehdr *ehdr;
  const Elf64_Phdr *phdr;

  if(!elf || elf_size < sizeof(Elf64_Ehdr)) {
    return -1;
  }

  ehdr = (const Elf64_Ehdr*)elf;
  if(ehdr->e_ident[0] != 0x7f || ehdr->e_ident[1] != 'E' ||
     ehdr->e_ident[2] != 'L'  || ehdr->e_ident[3] != 'F' ||
     ehdr->e_ident[4] != ELFCLASS64 || ehdr->e_ident[5] != ELFDATA2LSB ||
     ehdr->e_machine != EM_X86_64 ||
     (ehdr->e_type != ET_DYN && ehdr->e_type != ET_EXEC)) {
    return -1;
  }

  if(ehdr->e_ehsize < sizeof(Elf64_Ehdr) ||
     ehdr->e_phentsize != sizeof(Elf64_Phdr) ||
     ehdr->e_shentsize != sizeof(Elf64_Shdr)) {
    return -1;
  }

  if(ehdr->e_phoff > elf_size ||
     ehdr->e_phnum > (elf_size - ehdr->e_phoff) / sizeof(Elf64_Phdr)) {
    return -1;
  }

  if(ehdr->e_shnum &&
     (ehdr->e_shoff > elf_size ||
      ehdr->e_shnum > (elf_size - ehdr->e_shoff) / sizeof(Elf64_Shdr))) {
    return -1;
  }

  phdr = (const Elf64_Phdr*)(elf + ehdr->e_phoff);
  for(int i=0; i<ehdr->e_phnum; i++) {
    if(phdr[i].p_offset > elf_size ||
       phdr[i].p_filesz > elf_size - phdr[i].p_offset) {
      return -1;
    }
  }

  return 0;
}


/**
 * Load an ELF into the address space of a process with the given pid.
 **/
static intptr_t
elfldr_load(pid_t pid, const uint8_t *elf) {
  const Elf64_Ehdr *ehdr = (const Elf64_Ehdr*)elf;
  const Elf64_Phdr *phdr = (const Elf64_Phdr*)(elf + ehdr->e_phoff);
  const Elf64_Shdr *shdr = (const Elf64_Shdr*)(elf + ehdr->e_shoff);

  elfldr_ctx_t ctx = {.elf = elf, .pid=pid};

  size_t min_vaddr = -1;
  size_t max_vaddr = 0;

  int error = 0;

  // Compute size of virtual memory region.
  for(int i=0; i<ehdr->e_phnum; i++) {
    if(phdr[i].p_vaddr < min_vaddr) {
      min_vaddr = phdr[i].p_vaddr;
    }

    if(max_vaddr < phdr[i].p_vaddr + phdr[i].p_memsz) {
      max_vaddr = phdr[i].p_vaddr + phdr[i].p_memsz;
    }
  }

  min_vaddr = TRUNC_PG(min_vaddr);
  max_vaddr = ROUND_PG(max_vaddr);
  ctx.base_size = max_vaddr - min_vaddr;

  int flags = MAP_PRIVATE | MAP_ANONYMOUS;
  int prot = PROT_READ | PROT_WRITE;
  if(ehdr->e_type == ET_DYN) {
    ctx.base_addr = 0;
  } else if(ehdr->e_type == ET_EXEC) {
    ctx.base_addr = min_vaddr;
    flags |= MAP_FIXED;
  } else {
    LOG_PUTS("elfldr_load: ELF type not supported");
    return 0;
  }

  if(!(ctx.base_mirror=malloc(ctx.base_size))) {
    LOG_PERROR("malloc");
    return 0;
  }

  // Reserve an address space of sufficient size.
  if((ctx.base_addr=pt_mmap(pid, ctx.base_addr, ctx.base_size, prot,
			    flags, -1, 0)) == -1) {
    LOG_PT_PERROR(pid, "pt_mmap");
    free(ctx.base_mirror);
    return 0;
  }

  // Parse program headers.
  for(int i=0; i<ehdr->e_phnum && !error; i++) {
    switch(phdr[i].p_type) {
    case PT_LOAD:
      error = data_load(&ctx, &phdr[i]);
      break;
    }
  }

  // Apply relocations.
  for(int i=0; i<ehdr->e_shnum && !error; i++) {
    if(shdr[i].sh_type != SHT_RELA) {
      continue;
    }

    const Elf64_Rela* rela = (const Elf64_Rela*)(elf + shdr[i].sh_offset);
    for(int j=0; j<shdr[i].sh_size/sizeof(Elf64_Rela); j++) {
      switch(rela[j].r_info & 0xffffffffl) {
      case R_X86_64_RELATIVE:
	error = r_relative(&ctx, &rela[j]);
	break;
      }
    }
  }

  if(pt_copyin(ctx.pid, ctx.base_mirror, ctx.base_addr, ctx.base_size)) {
    LOG_PERROR("pt_copyin");
    error = 1;
  }

  // Set protection bits on mapped segments.
  for(int i=0; i<ehdr->e_phnum && !error; i++) {
    if(phdr[i].p_type != PT_LOAD || phdr[i].p_memsz == 0) {
      continue;
    }

    if(phdr[i].p_flags & PF_X) {
      if(kernel_mprotect(pid, ctx.base_addr + phdr[i].p_vaddr,
                         ROUND_PG(phdr[i].p_memsz),
                         PFLAGS(phdr[i].p_flags))) {
	LOG_PERROR("kernel_mprotect");
	error = 1;
      }
    } else {
      if(pt_mprotect(pid, ctx.base_addr + phdr[i].p_vaddr,
		     ROUND_PG(phdr[i].p_memsz),
		     PFLAGS(phdr[i].p_flags))) {
	LOG_PT_PERROR(pid, "pt_mprotect");
	error = 1;
      }
    }
  }

  if(pt_msync(pid, ctx.base_addr, ctx.base_size, MS_SYNC)) {
    LOG_PT_PERROR(pid, "pt_msync");
    error = 1;
  }

  free(ctx.base_mirror);

  if(error) {
    pt_munmap(pid, ctx.base_addr, ctx.base_size);
    return 0;
  }

  return ctx.base_addr + ehdr->e_entry;
}


/**
 * Create payload args in the address space of the process with the given pid.
 **/
static intptr_t
elfldr_payload_args(pid_t pid) {
  int victim_sock;
  int master_sock;
  intptr_t buf;
  int pipe0;
  int pipe1;

  if((buf=pt_mmap(pid, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
		  MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)) == -1) {
    LOG_PT_PERROR(pid, "pt_mmap");
    return 0;
  }

  if((master_sock=pt_socket(pid, AF_INET6, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
    LOG_PT_PERROR(pid, "pt_socket");
    return 0;
  }

  pt_setint(pid, buf+0x00, 20);
  pt_setint(pid, buf+0x04, IPPROTO_IPV6);
  pt_setint(pid, buf+0x08, IPV6_TCLASS);
  pt_setint(pid, buf+0x0c, 0);
  pt_setint(pid, buf+0x10, 0);
  pt_setint(pid, buf+0x14, 0);
  if(pt_setsockopt(pid, master_sock, IPPROTO_IPV6, IPV6_2292PKTOPTIONS, buf, 24)) {
    LOG_PT_PERROR(pid, "pt_setsockopt");
    return 0;
  }

  if((victim_sock=pt_socket(pid, AF_INET6, SOCK_DGRAM, IPPROTO_UDP)) < 0) {
    LOG_PT_PERROR(pid, "pt_socket");
    return 0;
  }

  pt_setint(pid, buf+0x00, 0);
  pt_setint(pid, buf+0x04, 0);
  pt_setint(pid, buf+0x08, 0);
  pt_setint(pid, buf+0x0c, 0);
  pt_setint(pid, buf+0x10, 0);
  if(pt_setsockopt(pid, victim_sock, IPPROTO_IPV6, IPV6_PKTINFO, buf, 20)) {
    LOG_PT_PERROR(pid, "pt_setsockopt");
    return 0;
  }

  if(kernel_overlap_sockets(pid, master_sock, victim_sock)) {
    LOG_PUTS("kernel_overlap_sockets failed");
    return 0;
  }

  if(pt_pipe(pid, buf)) {
    LOG_PT_PERROR(pid, "pt_pipe");
    return 0;
  }
  pipe0 = pt_getint(pid, buf);
  pipe1 = pt_getint(pid, buf+4);

  intptr_t args       = buf;
  intptr_t rwpipe     = buf + 0x100;
  intptr_t rwpair     = buf + 0x200;
  intptr_t kpipe_addr = kernel_get_proc_file(pid, pipe0);
  intptr_t payloadout = buf + 0x300;
  intptr_t getpid      = pt_resolve(pid, "HoLVWNanBBc");

  pt_setlong(pid, args + 0x00, getpid);
  pt_setlong(pid, args + 0x08, rwpipe);
  pt_setlong(pid, args + 0x10, rwpair);
  pt_setlong(pid, args + 0x18, kpipe_addr);
  pt_setlong(pid, args + 0x20, KERNEL_ADDRESS_DATA_BASE);
  pt_setlong(pid, args + 0x28, payloadout);
  pt_setint(pid, rwpipe + 0, pipe0);
  pt_setint(pid, rwpipe + 4, pipe1);
  pt_setint(pid, rwpair + 0, master_sock);
  pt_setint(pid, rwpair + 4, victim_sock);
  pt_setint(pid, payloadout, 0);

  return args;
}


/**
 * Prepare registers of a process for execution of an ELF.
 **/
static int
elfldr_prepare_exec(pid_t pid, const uint8_t *elf) {
  intptr_t entry;
  intptr_t args;
  struct reg r;

  if(pt_getregs(pid, &r)) {
    LOG_PERROR("pt_getregs");
    return -1;
  }

  if(!(entry=elfldr_load(pid, elf))) {
    LOG_PUTS("elfldr_load failed");
    return -1;
  }

  if(!(args=elfldr_payload_args(pid))) {
    LOG_PUTS("elfldr_payload_args failed");
    return -1;
  }

  pt_setlong(pid, r.r_rsp-8, r.r_rip);
  r.r_rsp -= 8;
  r.r_rip = entry;
  r.r_rdi = args;

  if(pt_setregs(pid, &r)) {
    LOG_PERROR("pt_setregs");
    return -1;
  }

  return 0;
}


/**
 * Set the name of a process.
 **/
static int
elfldr_set_procname(pid_t pid, const char* name) {
  intptr_t buf;

  if((buf=pt_mmap(pid, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
		  MAP_ANONYMOUS | MAP_PRIVATE, -1, 0)) == -1) {
    LOG_PT_PERROR(pid, "pt_mmap");
    return -1;
  }

  pt_copyin(pid, name, buf, strlen(name)+1);
  pt_syscall(pid, SYS_thr_set_name, -1, buf);
  pt_msync(pid, buf, PAGE_SIZE, MS_SYNC);
  pt_munmap(pid, buf, PAGE_SIZE);

  return 0;
}


/**
 * Escape jail and raise privileges.
 **/
int
elfldr_raise_privileges(pid_t pid) {
  static const uint8_t caps[16] = {0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
				   0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff};
  intptr_t vnode;

  if(!(vnode=kernel_get_root_vnode())) {
    return -1;
  }
  if(kernel_set_proc_rootdir(pid, vnode)) {
    return -1;
  }
  if(kernel_set_proc_jaildir(pid, 0)) {
    return -1;
  }
  if(kernel_set_ucred_uid(pid, 0)) {
    return -1;
  }
  if(kernel_set_ucred_caps(pid, caps)) {
    return -1;
  }

  return 0;
}


/**
 * Execute an ELF inside the process with the given pid.
 **/
int
elfldr_exec(pid_t pid, int stdio, const uint8_t* elf) {
  uint8_t caps[16];
  intptr_t jaildir;
  intptr_t rootdir;
  uint64_t authid;
  int error = 0;

  // backup privileges
  jaildir = kernel_get_proc_jaildir(pid);
  if(!(rootdir=kernel_get_proc_rootdir(pid))) {
    LOG_PUTS("kernel_get_proc_rootdir failed");
    pt_detach(pid, 0);
    return -1;
  }
  if(kernel_get_ucred_caps(pid, caps)) {
    LOG_PUTS("kernel_get_ucred_caps failed");
    pt_detach(pid, 0);
    return -1;
  }
  if(!(authid=kernel_get_ucred_authid(pid))) {
    LOG_PUTS("kernel_get_ucred_authid failed");
    pt_detach(pid, 0);
    return -1;
  }

  if(elfldr_raise_privileges(pid)) {
    LOG_PUTS("Unable to raise privileges");
    pt_detach(pid, 0);
    return -1;
  }

  if(stdio > 0) {
    stdio = pt_rdup(pid, getpid(), stdio);

    pt_close(pid, STDERR_FILENO);
    pt_close(pid, STDOUT_FILENO);
    pt_close(pid, STDIN_FILENO);

    pt_dup2(pid, stdio, STDIN_FILENO);
    pt_dup2(pid, stdio, STDOUT_FILENO);
    pt_dup2(pid, stdio, STDERR_FILENO);

    pt_close(pid, stdio);
  }

  if(elfldr_prepare_exec(pid, elf)) {
    error = -1;
  }

  // restore privileges
  if(kernel_set_proc_jaildir(pid, jaildir)) {
    LOG_PUTS("kernel_set_proc_jaildir failed");
    error = -1;
  }
  if(kernel_set_proc_rootdir(pid, rootdir)) {
    LOG_PUTS("kernel_set_proc_rootdir failed");
    error = -1;
  }

  if(kernel_set_ucred_caps(pid, caps)) {
    LOG_PUTS("kernel_set_ucred_caps failed");
    error = -1;
  }
  if(kernel_set_ucred_authid(pid, authid)) {
    LOG_PUTS("kernel_set_ucred_authid failed");
    error = -1;
  }

  if(pt_detach(pid, 0)) {
    LOG_PERROR("pt_detach");
    error = -1;
  }

  return error;
}


/**
 * Set the heap size for libc.
 **/
static int
elfldr_set_heap_size(pid_t pid, ssize_t size) {
  intptr_t sceLibcHeapSize;
  intptr_t sceLibcParam;
  intptr_t sceProcParam;
  intptr_t Need_sceLibc;

  if(!(sceProcParam=pt_sceKernelGetProcParam(pid))) {
    LOG_PT_PERROR(pid, "pt_sceKernelGetProcParam");
    return -1;
  }

  if(pt_copyout(pid, sceProcParam+56, &sceLibcParam,
		sizeof(sceLibcParam))) {
    LOG_PERROR("pt_copyout");
    return -1;
  }

  if(pt_copyout(pid, sceLibcParam+16, &sceLibcHeapSize,
		sizeof(sceLibcHeapSize))) {
    LOG_PERROR("pt_copyout");
    return -1;
  }

  if(pt_setlong(pid, sceLibcHeapSize, size)) {
    LOG_PERROR("pt_setlong");
    return -1;
  }

  if(size != -1) {
    return 0;
  }

  if(pt_copyout(pid, sceLibcParam+72, &Need_sceLibc,
		sizeof(Need_sceLibc))) {
    LOG_PERROR("pt_copyout");
    return -1;
  }

  return pt_setlong(pid, sceLibcParam+32, Need_sceLibc);
}

/**
 * Set the working directory of a stopped child before its payload starts.
 **/
static int
elfldr_set_cwd(pid_t pid, const char* cwd) {
  intptr_t buf;
  long result;
  int child_errno;
  int cleanup_result;

  elfldr_trace("ELFLDR_CWD_ENTRY", pid,
               cwd ? (long)strlen(cwd) : -1, 0);
  if(!cwd || !cwd[0]) {
    elfldr_trace("ELFLDR_CWD_SKIPPED", pid, 0, 0);
    return 0;
  }

  buf = pt_mmap(pid, 0, PAGE_SIZE, PROT_READ | PROT_WRITE,
                MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  if(buf == -1) {
    elfldr_trace("ELFLDR_CWD_MMAP_FAILED", pid, -1, errno);
    LOG_PT_PERROR(pid, "pt_mmap(cwd)");
    return -1;
  }
  elfldr_trace("ELFLDR_CWD_MMAP_OK", pid, (long)buf, 0);

  if(pt_copyin(pid, cwd, buf, strlen(cwd)+1)) {
    int copy_error = errno;
    elfldr_trace("ELFLDR_CWD_COPYIN_FAILED", pid, -1, copy_error);
    LOG_PT_PERROR(pid, "pt_copyin(cwd)");
    cleanup_result = pt_munmap(pid, buf, PAGE_SIZE);
    elfldr_trace("ELFLDR_CWD_MUNMAP_AFTER_COPYIN", pid,
                 cleanup_result, cleanup_result < 0 ? errno : 0);
    return -1;
  }
  elfldr_trace("ELFLDR_CWD_COPYIN_OK", pid, (long)strlen(cwd)+1, 0);

  result = pt_syscall(pid, SYS_chdir, buf);
  if(result < 0) {
    // Read errno from the tracee before any cleanup syscall can overwrite it.
    child_errno = pt_errno(pid);
    elfldr_trace("ELFLDR_CWD_CHDIR_FAILED", pid, result, child_errno);
  } else {
    elfldr_trace("ELFLDR_CWD_CHDIR_OK", pid, result, 0);
  }

  cleanup_result = pt_munmap(pid, buf, PAGE_SIZE);
  elfldr_trace("ELFLDR_CWD_MUNMAP", pid, cleanup_result,
               cleanup_result < 0 ? errno : 0);

  return result < 0 ? -1 : 0;
}


static int
sys_budget_set(long budget) {
  return __syscall(0x23b, budget);
}


static int
elfldr_rfork_entry(void* argv) {
  if(sys_budget_set(0)) {
    klog_perror("sys_budget_set");
    return -1;
  }
  if(open("/dev/deci_stdin", O_RDONLY) < 0) {
    klog_perror("open");
    return -1;
  }
  if(open("/dev/deci_stdout", O_WRONLY) < 0) {
    klog_perror("open");
    return -1;
  }
  if(open("/dev/deci_stderr", O_WRONLY) < 0) {
    klog_perror("open");
    return -1;
  }

  if(ptrace(PT_TRACE_ME, 0, 0, 0)) {
    klog_perror("ptrace");
    return -1;
  }

  execve(SceSpZeroConf, argv, 0);
  klog_perror("execve");
  return -1;
}


/**
 * Execute an ELF inside a new process, optionally setting its working directory.
 **/
pid_t
elfldr_spawn_cwd(const char* cwd, int stdio, char* const argv[],
                 const uint8_t* elf, size_t payload_size) {
  intptr_t libkernel_entry;
  off_t need_reloc_offset;
  intptr_t eboot_entry;
  off_t main_offset;
  struct kevent evt;
  void *stack;
  pid_t pid;
  int kq;

  elfldr_trace("ELFLDR_CWD_DIAGNOSTICS_V2", -1,
               (long)payload_size, 0);
  elfldr_trace("ELFLDR_SPAWN_BEGIN", -1, (long)payload_size, 0);
  if(!argv || !argv[0] || elfldr_sanity_check(elf, payload_size)) {
    elfldr_trace("ELFLDR_ELF_VALIDATION_FAILED", -1,
                 (long)payload_size, ENOEXEC);
    errno = ENOEXEC;
    LOG_PUTS("Invalid ELF payload or argv");
    return -1;
  }

  if(elfldr_enable_debug_mode()) {
    elfldr_trace("ELFLDR_DEBUG_MODE_FAILED", -1, -1, errno);
    return -1;
  }

  if((kq=kqueue()) < 0) {
    elfldr_trace("ELFLDR_KQUEUE_FAILED", -1, -1, errno);
    LOG_PERROR("kqueue");
    return -1;
  }

  if(!(stack=malloc(PAGE_SIZE))) {
    elfldr_trace("ELFLDR_STACK_ALLOC_FAILED", -1, -1, errno);
    LOG_PERROR("malloc");
    close(kq);
    return -1;
  }

  if((pid=rfork_thread(RFPROC | RFCFDG | RFMEM, stack+PAGE_SIZE-8,
                       elfldr_rfork_entry, (void*)argv)) < 0) {
    elfldr_trace("ELFLDR_RFORK_FAILED", -1, -1, errno);
    LOG_PERROR("rfork_thread");
    free(stack);
    close(kq);
    return -1;
  }
  elfldr_trace("ELFLDR_RFORK_OK", pid, pid, 0);

  EV_SET(&evt, pid, EVFILT_PROC, EV_ADD, NOTE_EXEC, 0, 0);
  if(kevent(kq, &evt, 1, &evt, 1, 0) < 0) {
    elfldr_trace("ELFLDR_KEVENT_EXEC_FAILED", pid, -1, errno);
    LOG_PERROR("kevent");
    free(stack);
    close(kq);
    pt_detach(pid, SIGKILL);
    return -1;
  }

  if(waitpid(pid, 0, 0) < 0) {
    elfldr_trace("ELFLDR_EXEC_WAIT_FAILED", pid, -1, errno);
    LOG_PERROR("waitpid");
    free(stack);
    close(kq);
    pt_detach(pid, SIGKILL);
    return -1;
  }

  free(stack);
  close(kq);
  elfldr_trace("ELFLDR_CHILD_STOPPED_AT_EXEC", pid, 0, 0);

  // The process is stopped at the libkernel entry after execve.
  if(!(libkernel_entry=kernel_dynlib_entry_addr(pid, 1))) {
    elfldr_trace("ELFLDR_LIBKERNEL_ENTRY_FAILED", pid, 0, errno);
    LOG_PUTS("kernel_dynlib_entry_addr(libkernel) failed");
    pt_detach(pid, SIGKILL);
    return -1;
  }
  elfldr_trace("ELFLDR_LIBKERNEL_ENTRY_OK", pid,
               (long)libkernel_entry, 0);

  if(!(eboot_entry=kernel_dynlib_entry_addr(pid, 0))) {
    elfldr_trace("ELFLDR_EBOOT_ENTRY_FAILED", pid, 0, errno);
    LOG_PUTS("kernel_dynlib_entry_addr(eboot) failed");
    pt_detach(pid, SIGKILL);
    return -1;
  }
  elfldr_trace("ELFLDR_EBOOT_ENTRY_OK", pid, (long)eboot_entry, 0);

  if(kernel_get_fw_version() < 0x14000000) {
    need_reloc_offset = 15;
    main_offset = 58;
  } else {
    need_reloc_offset = 15;
    main_offset = 63;
  }
  elfldr_trace("ELFLDR_BREAKPOINT_OFFSETS", pid,
               ((long)need_reloc_offset << 16) | (long)main_offset,
               (int)kernel_get_fw_version());

  // Let libkernel perform dependency processing and relocation itself.
  if(pt_breakat(pid, libkernel_entry + need_reloc_offset)) {
    elfldr_trace("ELFLDR_NEEDED_RELOCATE_BREAK_FAILED", pid,
                 (long)(libkernel_entry + need_reloc_offset), errno);
    LOG_PERROR("pt_breakat(libkernel)");
    pt_detach(pid, SIGKILL);
    return -1;
  }
  elfldr_trace("ELFLDR_NEEDED_RELOCATE_BREAK_OK", pid,
               (long)(libkernel_entry + need_reloc_offset), 0);

  // Allow libc to allocate arbitrary amounts of memory after relocation.
  int heap_result = elfldr_set_heap_size(pid, -1);
  elfldr_trace(heap_result ? "ELFLDR_HEAP_SETUP_FAILED"
                           : "ELFLDR_HEAP_SETUP_OK",
               pid, heap_result, errno);
  (void)heap_result;

  // Continue until just before eboot invokes main().
  if(pt_breakat(pid, eboot_entry + main_offset)) {
    elfldr_trace("ELFLDR_MAIN_BREAK_FAILED", pid,
                 (long)(eboot_entry + main_offset), errno);
    LOG_PERROR("pt_breakat(eboot)");
    pt_detach(pid, SIGKILL);
    return -1;
  }
  elfldr_trace("ELFLDR_MAIN_BREAK_OK", pid,
               (long)(eboot_entry + main_offset), 0);

  if(elfldr_set_cwd(pid, cwd)) {
    elfldr_trace("ELFLDR_CWD_SETUP_FAILED", pid, -1, errno);
    pt_detach(pid, SIGKILL);
    return -1;
  }
  elfldr_trace("ELFLDR_CWD_SETUP_OK", pid, 0, 0);

  elfldr_set_procname(pid, argv[0]);
  elfldr_trace("ELFLDR_PAYLOAD_EXEC_BEGIN", pid, (long)payload_size, 0);
  if(elfldr_exec(pid, stdio, elf)) {
    elfldr_trace("ELFLDR_PAYLOAD_EXEC_FAILED", pid, -1, errno);
    kill(pid, SIGKILL);
    return -1;
  }

  elfldr_trace("ELFLDR_SPAWN_SUCCESS", pid, pid, 0);
  return pid;
}


/**
 * Upstream-compatible spawn API without an explicit working directory.
 **/
pid_t
elfldr_spawn(int stdio, char* const argv[], const uint8_t* elf,
             size_t payload_size) {
  return elfldr_spawn_cwd(NULL, stdio, argv, elf, payload_size);
}


/**
 * Fint the pid of a process with the given name.
 **/
pid_t
elfldr_find_pid(const char* name) {
  int mib[4] = {1, 14, 8, 0};
  pid_t mypid = getpid();
  pid_t pid = -1;
  size_t buf_size;
  uint8_t *buf;

  if(sysctl(mib, 4, 0, &buf_size, 0, 0)) {
    LOG_PERROR("sysctl");
    return -1;
  }

  if(!(buf=malloc(buf_size))) {
    LOG_PERROR("malloc");
    return -1;
  }

  if(sysctl(mib, 4, buf, &buf_size, 0, 0)) {
    LOG_PERROR("sysctl");
    free(buf);
    return -1;
  }

  for(uint8_t *ptr=buf; ptr<(buf+buf_size);) {
    int ki_structsize = *(int*)ptr;
    pid_t ki_pid = *(pid_t*)&ptr[72];
    char *ki_tdname = (char*)&ptr[447];

    ptr += ki_structsize;
    if(!strcmp(name, ki_tdname) && ki_pid != mypid) {
      pid = ki_pid;
    }
  }

  free(buf);

  return pid;
}


/**
 * Read an ELF from a given socket.
 **/
int
elfldr_read(int fd, uint8_t** elf, size_t* elf_size) {
  Elf64_Shdr *shdr;
  Elf64_Ehdr ehdr;
  uint8_t* buf;
  uint8_t* bak;
  size_t size;
  off_t shend;
  size_t rem;

  if(recv(fd, &ehdr, sizeof(ehdr), MSG_WAITALL) != sizeof(ehdr)) {
    return -1;
  }

  if(ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
     ehdr.e_ident[2] != 'L'  || ehdr.e_ident[3] != 'F') {
    errno = ENOEXEC;
    return -1;
  }

  size = ehdr.e_shoff + ehdr.e_shnum * sizeof(Elf64_Ehdr);
  if(!(buf=malloc(size))) {
    return -1;
  }

  memcpy(buf, &ehdr, sizeof(ehdr));
  rem = size - sizeof(ehdr);
  if(recv(fd, buf + sizeof(ehdr), rem, MSG_WAITALL) != rem) {
    free(buf);
    return -1;
  }

  shend = 0;
  shdr = (Elf64_Shdr*)(buf + ehdr.e_shoff);
  for(int i=0; i<ehdr.e_shnum; i++) {
    if(shdr[i].sh_type == SHT_NOBITS) {
      continue;
    }
    size_t end = shdr[i].sh_offset + shdr[i].sh_size;
    if(end > shend) {
      shend = end;
    }
  }

  // sections appear before section headers
  if(shend <= size) {
    *elf = buf;
    *elf_size = size;
    return 0;
  }

  bak = buf;
  if(!(buf=realloc(buf, shend))) {
    free(bak);
    return -1;
  }

  rem = shend - size;
  if(recv(fd, buf + size, rem, MSG_WAITALL) != rem) {
    free(buf);
    return -1;
  }

  *elf = buf;
  *elf_size = shend;

  return 0;
}
