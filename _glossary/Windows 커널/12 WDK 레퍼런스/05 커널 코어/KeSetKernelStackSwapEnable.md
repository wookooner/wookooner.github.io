---
title: "KeSetKernelStackSwapEnable"
ko: "커널 스택 스왑 설정"
kind: function
summary: "KeSetKernelStackSwapEnable 루틴에 대해 설명한다."
defined_in: "ntifs.h · NtosKrnl.exe"
decl: ntifs
module: "[[ntoskrnl.exe]]"
related: ["[[KeInitializeEvent]]", "[[KeWaitForSingleObject]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kesetkernelstackswapenable"
---

## 공식 설명

> Learn more about the KeSetKernelStackSwapEnable routine.

| 항목 | 값 |
|---|---|
| 헤더 | `ntifs.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 2000 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Enable` | in | Specifies whether to enable swapping of the stack that belongs to the calling thread. |  |

## 반환값

KeSetKernelStackSwapEnable returns a BOOLEAN value that indicates whether stack swapping was enabled at the time that the call was initiated.

## 출처

- Microsoft Learn: [KeSetKernelStackSwapEnable](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/nf-ntifs-kesetkernelstackswapenable)
