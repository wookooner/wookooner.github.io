---
title: "KSTART_ROUTINE"
ko: "스레드 시작 루틴"
kind: function
summary: "ThreadStart 루틴은 드라이버가 만든 시스템 스레드의 진입점을 제공한다."
defined_in: "각 드라이버가 구현 (프로토타입: wdm.h)"
decl: driver_impl
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kstart_routine"
---

## 공식 설명

> The ThreadStart routine provides an entry point for a driver-created system thread.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Called at PASSIVE_LEVEL. |
| 최소 지원 | Supported starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `StartContext` | in | A caller-supplied pointer to driver-defined context information that is specified in the StartContext parameter a previous call to PsCreateSystemThread. |  |

## 출처

- Microsoft Learn: [KSTART_ROUTINE](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nc-wdm-kstart_routine)
