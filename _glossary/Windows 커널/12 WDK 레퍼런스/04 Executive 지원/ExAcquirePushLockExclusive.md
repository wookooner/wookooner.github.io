---
title: "ExAcquirePushLockExclusive"
ko: "푸시 락 배타 획득"
kind: function
summary: "호출 스레드가 배타적으로 접근하도록 지정한 푸시 락을 획득한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExInitializePushLock]]", "[[KeEnterCriticalRegion]]", "[[ExReleasePushLockExclusive]]", "[[ExAcquirePushLockShared]]", "[[KeLeaveCriticalRegion]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirepushlockexclusive"
---

## 공식 설명

> Acquires the given push lock for exclusive access by the calling thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 1809 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lock` |  |  |  |

## 출처

- Microsoft Learn: [ExAcquirePushLockExclusive](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exacquirepushlockexclusive)
