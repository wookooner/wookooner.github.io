---
title: "ExInitializePushLock"
ko: "푸시 락 초기화"
kind: function
summary: "푸시 락 변수를 초기화한다."
defined_in: "wdm.h"
decl: wdm
module: "[[Executive Support]]"
related: ["[[ExAcquirePushLockExclusive]]", "[[ExReleasePushLockExclusive]]", "[[ExAcquirePushLockShared]]", "[[ExReleasePushLockShared]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializepushlock"
---

## 공식 설명

> Initializes a push lock variable.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| 최소 지원 | Windows 10, version 1809 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PushLock` | Out | Pointer to the caller-supplied storage, which must be at least the value of sizeof(EX_PUSH_LOCK), for the push lock variable to be initialized. |  |

## 출처

- Microsoft Learn: [ExInitializePushLock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exinitializepushlock)
