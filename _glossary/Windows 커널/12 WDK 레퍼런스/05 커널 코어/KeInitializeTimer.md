---
title: "KeInitializeTimer"
ko: "타이머 객체 초기화"
kind: function
summary: "KeInitializeTimer 루틴은 타이머 객체를 초기화한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializetimer"
---

## 공식 설명

> The KeInitializeTimer routine initializes a timer object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Timer` | out | Pointer to a timer object, for which the caller provides the storage. |  |

## 출처

- Microsoft Learn: [KeInitializeTimer](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keinitializetimer)
