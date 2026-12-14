---
title: "MmProbeAndLockPages"
ko: "MDL 대상 페이지 확인·잠금"
kind: "function"
aliases: []
summary: "요청한 접근 방식에 맞는 메모리 페이지를 확인하고 MDL을 통해 잠근다."
defined_in: "Windows 메모리 기술자"
related: ["[[MDL]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

요청한 접근 방식에 맞는 메모리 페이지를 확인하고 MDL을 통해 잠근다.

## 헷갈리는 점

MDL 구조체 자체를 할당하는 단계와 다르다.

## 확인 방법

수집 문헌 124번(「Windows Kernel Security – A Deep Dive into Two Exploits Demonstrated at Pwn2Own」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).

## 공식 레퍼런스 (Microsoft Learn)

> The MmProbeAndLockPages routine probes the specified virtual memory pages, makes them resident, and locks them in memory.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `MemoryDescriptorList` | in, out | A pointer to an MDL that specifies a virtual memory buffer. |  |
| `AccessMode` | in | The access mode in which to probe the arguments, either KernelMode or UserMode. |  |
| `Operation` | in | The type of operation for which the caller wants the access rights probed and the pages locked. |  |

### 출처

- Microsoft Learn: [MmProbeAndLockPages](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmprobeandlockpages)
