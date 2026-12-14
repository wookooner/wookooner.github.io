---
title: "ExReleasePushLockShared"
ko: "푸시 락 공유 해제"
kind: function
summary: "현재 스레드가 소유한 공유 접근용 푸시 락을 해제한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquirePushLockExclusive]]", "[[ExAcquirePushLockShared]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasepushlockshared"
---

## 공식 설명

> Releases a specified push lock for shared access owned by the current thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 1809 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Lock` |  |  |  |

## 출처

- Microsoft Learn: [ExReleasePushLockShared](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exreleasepushlockshared)
