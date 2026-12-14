---
title: "RtlCreateHeap"
ko: "힙 객체 생성"
kind: function
summary: "RtlCreateHeap 루틴은 호출 프로세스가 사용할 수 있는 힙 객체를 생성한다. 이 루틴은 프로세스의 가상 주소 공간에 공간을 예약하고 이 블록의 지정한 초기 부분에 물리 저장소를 할당한다."
defined_in: "ntifs.h · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode)"
decl: ntifs
module: "[[Run-Time Library]]"
related: ["[[RtlAllocateHeap]]", "[[RtlDestroyHeap]]", "[[RtlFreeHeap]]", "[[ZwAllocateVirtualMemory]]", "[[ExInitializeResourceLite]]", "[[ExReinitializeResourceLite]]", "[[RTL_HEAP_PARAMETERS]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateheap"
---

## 공식 설명

> The RtlCreateHeap routine creates a heap object that can be used by the calling process. This routine reserves space in the virtual address space of the process and allocates physical storage for a specified initial portion of this block.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | < DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib · NtosKrnl.exe (kernel mode); Ntdll.dll (user mode) |
| 최소 지원 | Windows XP |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Flags` | in | Flags specifying optional attributes of the heap. | [[RtlAllocateHeap]], [[RtlFreeHeap]] |
| `HeapBase` | in, optional | Specifies one of two actions: If HeapBase is a non-NULL value, it specifies the base address for a block of caller-allocated memory to use for the heap. |  |
| `ReserveSize` | in, optional | If ReserveSize is a nonzero value, it specifies the initial amount of memory, in bytes, to reserve for the heap. |  |
| `CommitSize` | in, optional | If CommitSize is a nonzero value, it specifies the initial amount of memory, in bytes, to commit for the heap. |  |
| `Lock` | in, optional | Pointer to an opaque ERESOURCE structure to be used as a resource lock. | [[ExInitializeResourceLite]], [[ExReinitializeResourceLite]] |
| `Parameters` | in, optional | Pointer to a RTL_HEAP_PARAMETERS structure that contains parameters to be applied when creating the heap. | [[RTL_HEAP_PARAMETERS]] |

## 반환값

On success, RtlCreateHeap returns a handle to be used in accessing the created heap.

## 출처

- Microsoft Learn: [RtlCreateHeap](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-rtlcreateheap)
