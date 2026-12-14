---
title: "IoAllocateMdl"
ko: "MDL 기술자 할당"
kind: "function"
aliases: []
summary: "지정한 버퍼 범위를 기술할 MDL을 할당하고 필요한 경우 IRP에 연결한다."
defined_in: "Windows 메모리 기술자"
related: ["[[MDL]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

지정한 버퍼 범위를 기술할 MDL을 할당하고 필요한 경우 IRP에 연결한다.

## 헷갈리는 점

기술자를 할당한 사실만으로 해당 버퍼의 페이지가 잠긴 것은 아니다.

## 확인 방법

수집 문헌 102번(「Breaking Boundaries: Investigating Vulnerable Drivers and Mitigating Risks」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).

## 공식 레퍼런스 (Microsoft Learn)

> The IoAllocateMdl routine allocates a memory descriptor list (MDL) large enough to map a buffer, given the buffer's starting address and length. Optionally, this routine associates the MDL with an IRP.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `VirtualAddress` | in, optional | Pointer to the base virtual address of the buffer the MDL is to describe. |  |
| `Length` | in | Specifies the length, in bytes, of the buffer that the MDL is to describe. |  |
| `SecondaryBuffer` | in | Indicates whether the buffer is a primary or secondary buffer. |  |
| `ChargeQuota` | in | Reserved for system use. |  |
| `Irp` | in, out, optional | Pointer to an IRP to be associated with the MDL. |  |

### 반환값

IoAllocateMdl returns a pointer to an MDL, or, if the MDL cannot be allocated, it returns NULL.

### 출처

- Microsoft Learn: [IoAllocateMdl](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ioallocatemdl)
