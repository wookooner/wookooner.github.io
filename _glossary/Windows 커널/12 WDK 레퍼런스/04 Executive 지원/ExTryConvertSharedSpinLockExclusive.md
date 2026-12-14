---
title: "ExTryConvertSharedSpinLockExclusive"
ko: "공유 스핀 락 배타 변환 시도"
kind: function
summary: "ExTryConvertSharedSpinLockExclusive 루틴은 스핀 락의 접근 상태를 공유 접근으로 획득한 상태에서 배타 접근 상태로 변환하려 시도한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquireSpinLockShared]]", "[[ExAcquireSpinLockSharedAtDpcLevel]]", "[[ExReleaseSpinLockExclusive]]", "[[ExReleaseSpinLockExclusiveFromDpcLevel]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-extryconvertsharedspinlockexclusive"
---

## 공식 설명

> The ExTryConvertSharedSpinLockExclusive routine attempts to convert the access state of a spin lock from acquired for shared access to exclusive access.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | Ntoskrnl.lib |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `SpinLock` | in, out | A pointer to the spin lock whose access state is to be converted to exclusive access. |  |

## 반환값

ExTryConvertSharedSpinLockExclusive returns TRUE if the conversion succeeds; otherwise, it returns FALSE.

## 출처

- Microsoft Learn: [ExTryConvertSharedSpinLockExclusive](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-extryconvertsharedspinlockexclusive)
