---
title: "KeTryToAcquireGuardedMutex"
ko: "가드 뮤텍스 획득 시도"
kind: function
summary: "KeTryToAcquireGuardedMutex 루틴은 사용 가능한 경우 guarded mutex를 획득한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ketrytoacquireguardedmutex"
---

## 공식 설명

> The KeTryToAcquireGuardedMutex routine acquires a guarded mutex, if available.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mutex` | in, out | Pointer to the KGUARDED_MUTEX structure for the guarded mutex. |  |

## 반환값

KeTryToAcquireGuardedMutex returns TRUE if the mutex is acquired, and FALSE otherwise.

## 출처

- Microsoft Learn: [KeTryToAcquireGuardedMutex](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-ketrytoacquireguardedmutex)
