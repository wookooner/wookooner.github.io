---
title: "KeInitializeGuardedMutex"
ko: "가드 뮤텍스 초기화"
kind: function
summary: "KeInitializeGuardedMutex 루틴은 guarded mutex를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializeguardedmutex"
---

## 공식 설명

> The KeInitializeGuardedMutex routine initializes a guarded mutex.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 with Service Pack 1 (SP1) and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mutex` | out | Pointer to the KGUARDED_MUTEX structure to initialize. |  |

## 출처

- Microsoft Learn: [KeInitializeGuardedMutex](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializeguardedmutex)
