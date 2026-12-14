---
title: "KeReleaseGuardedMutexUnsafe"
ko: "가드 뮤텍스 해제(Unsafe)"
kind: function
summary: "KeReleaseGuardedMutexUnsafe 루틴은 KeAcquireGuardedMutexUnsafe로 획득한 guarded mutex를 해제한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseguardedmutexunsafe"
---

## 공식 설명

> The KeReleaseGuardedMutexUnsafe routine releases a guarded mutex acquired by KeAcquireGuardedMutexUnsafe.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FastMutex` | in, out | Pointer to the KGUARDED_MUTEX structure for the guarded mutex. |  |

## 출처

- Microsoft Learn: [KeReleaseGuardedMutexUnsafe](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereleaseguardedmutexunsafe)
