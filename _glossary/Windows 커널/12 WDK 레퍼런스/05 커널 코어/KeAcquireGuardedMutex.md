---
title: "KeAcquireGuardedMutex"
ko: "가드 뮤텍스 획득"
kind: function
summary: "KeAcquireGuardedMutex 루틴에 대해 알아본다."
defined_in: "wdm.h"
decl: wdm
module: "[[ntoskrnl.exe]]"
related: ["[[KeReleaseGuardedMutex]]", "[[KeTryToAcquireGuardedMutex]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireguardedmutex"
---

## 공식 설명

> Learn more about the KeAcquireGuardedMutex routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Mutex` | in, out |  |  |

## 출처

- Microsoft Learn: [KeAcquireGuardedMutex](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keacquireguardedmutex)
