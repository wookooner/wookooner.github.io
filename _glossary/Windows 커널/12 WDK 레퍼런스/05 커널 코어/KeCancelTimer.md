---
title: "KeCancelTimer"
ko: "타이머 객체 큐 제거"
kind: function
summary: "KeCancelTimer 루틴은 타이머 간격이 설정되어 있었다면 그 만료 전에 타이머 객체를 큐에서 제거한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kecanceltimer"
---

## 공식 설명

> The KeCancelTimer routine dequeues a timer object before the timer interval, if any was set, expires.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `unnamedParam1` | in, out | Pointer to an initialized timer object, for which the caller provides the storage. |  |

## 반환값

If the specified timer object is in the system timer queue, KeCancelTimer returns TRUE.

## 출처

- Microsoft Learn: [KeCancelTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kecanceltimer)
