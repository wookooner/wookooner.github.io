---
title: "KeReadStateTimer"
ko: "타이머 상태 읽기"
kind: function
summary: "KeReadStateTimer 루틴은 타이머 객체의 현재 상태를 읽는다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatetimer"
---

## 공식 설명

> The KeReadStateTimer routine reads the current state of a timer object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | in | A pointer to an initialized timer object, for which the caller provides the storage. |  |

## 반환값

KeReadStateTimer returns TRUE if the current state of the timer object is signaled; otherwise, it returns FALSE.

## 출처

- Microsoft Learn: [KeReadStateTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kereadstatetimer)
