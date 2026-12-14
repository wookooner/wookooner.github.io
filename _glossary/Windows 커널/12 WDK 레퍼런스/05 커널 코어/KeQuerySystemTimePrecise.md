---
title: "KeQuerySystemTimePrecise"
ko: "정밀 현재 시스템 시간 조회"
kind: function
summary: "KeQuerySystemTimePrecise 루틴은 현재 시스템 시간을 가져오며 KeQuerySystemTime 루틴보다 정밀하다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerysystemtimeprecise"
---

## 공식 설명

> The KeQuerySystemTimePrecise routine retrieves the current system time, and is more precise than the KeQuerySystemTime routine.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 8. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CurrentTime` | out | A pointer to a LARGE_INTEGER variable into which the routine writes the current system time. |  |

## 출처

- Microsoft Learn: [KeQuerySystemTimePrecise](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerysystemtimeprecise)
