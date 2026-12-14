---
title: "ExTryAcquirePushLockShared"
ko: "푸시 락 공유 획득 시도"
kind: function
summary: "호출 스레드가 공유 방식으로 접근하도록 지정한 푸시 락의 획득을 시도한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExTryAcquirePushLockExclusive]]", "[[ExInitializePushLock]]", "[[KeEnterCriticalRegion]]", "[[ExReleasePushLockExclusive]]", "[[ExAcquirePushLockShared]]", "[[ExReleasePushLockShared]]", "[[KeLeaveCriticalRegion]]", "[[ExAcquirePushLockExclusive]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-extryacquirepushlockshared"
---

## 공식 설명

> Try to acquire the given push lock for shared access by the calling thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lock` |  |  |  |

## 반환값

If the lock is successfully acquired, the return value is nonzero.

## 출처

- Microsoft Learn: [ExTryAcquirePushLockShared](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-extryacquirepushlockshared)
