---
title: "IoGetStackLimits"
ko: "스택 경계 조회"
kind: function
summary: "IoGetStackLimits 루틴은 현재 스레드 스택 프레임의 경계를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetstacklimits"
---

## 공식 설명

> The IoGetStackLimits routine returns the boundaries of the current thread's stack frame.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | See Remarks section. |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `LowLimit` | out | Pointer to a caller-supplied variable in which this routine returns the lower offset of the current thread's stack frame. |  |
| `HighLimit` | out | Pointer to a caller-supplied variable in which this routine returns the higher offset of the current thread's stack frame. |  |

## 출처

- Microsoft Learn: [IoGetStackLimits](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetstacklimits)
