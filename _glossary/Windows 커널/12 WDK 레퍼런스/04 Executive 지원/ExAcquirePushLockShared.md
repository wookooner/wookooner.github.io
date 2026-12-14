---
title: "ExAcquirePushLockShared"
ko: "푸시 락 공유 획득"
kind: function
summary: "호출 스레드가 공유 방식으로 접근하도록 지정한 푸시 락을 획득한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExInitializePushLock]]", "[[KeEnterCriticalRegion]]", "[[ExReleasePushLockShared]]", "[[ExAcquirePushLockExclusive]]", "[[KeLeaveCriticalRegion]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirepushlockshared"
---

## 공식 설명

> Acquires the given push lock for shared access by the calling thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 1809 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lock` |  |  |  |

## 출처

- Microsoft Learn: [ExAcquirePushLockShared](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirepushlockshared)
