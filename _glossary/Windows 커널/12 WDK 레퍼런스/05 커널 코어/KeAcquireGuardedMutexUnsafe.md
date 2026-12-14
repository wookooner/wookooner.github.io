---
title: "KeAcquireGuardedMutexUnsafe"
ko: "가드 뮤텍스 획득(Unsafe)"
kind: function
summary: "KeAcquireGuardedMutexUnsafe 함수에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeReleaseGuardedMutexUnsafe]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireguardedmutexunsafe"
---

## 공식 설명

> Learn more about the KeAcquireGuardedMutexUnsafe function.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `FastMutex` | in, out |  |  |

## 출처

- Microsoft Learn: [KeAcquireGuardedMutexUnsafe](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireguardedmutexunsafe)
