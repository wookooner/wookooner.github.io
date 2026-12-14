---
title: "ExAllocatePoolWithTag"
ko: "태그를 붙이는 기존 풀 할당"
kind: "function"
aliases: []
summary: "풀 종류, 바이트 수, 태그를 받아 커널 풀을 할당하는 이전 세대 인터페이스다."
defined_in: "Windows 메모리 지원"
related: ["[[RtlCopyMemory]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

풀 종류, 바이트 수, 태그를 받아 커널 풀을 할당하는 이전 세대 인터페이스다.

## 헷갈리는 점

ExAllocatePool2와 이름만 다른 것이 아니다. 초기화 보장은 해당 API 규약을 확인한다.

## 확인 방법

수집 문헌 027번(「“Move aside, signature scanning!” Better kernel data discovery through lookaside lists」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).

## 공식 레퍼런스 (Microsoft Learn)

> Obsolete. Use ExAllocatePool2 instead. The ExAllocatePoolWithTag routine allocates pool memory of the specified type and returns a pointer to the allocated block.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PoolType` | in | The type of pool memory to allocate. |  |
| `NumberOfBytes` | in | The number of bytes to allocate. |  |
| `Tag` | in | The pool tag to use for the allocated memory. |  |

### 반환값

ExAllocatePoolWithTag returns NULL if there is insufficient memory in the free pool to satisfy the request.

### 출처

- Microsoft Learn: [ExAllocatePoolWithTag](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exallocatepoolwithtag)
