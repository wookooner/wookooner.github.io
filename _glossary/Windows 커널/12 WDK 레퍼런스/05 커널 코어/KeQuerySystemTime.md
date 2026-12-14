---
title: "KeQuerySystemTime"
ko: "현재 시스템 시간 조회"
kind: function
summary: "KeQuerySystemTime 루틴은 현재 시스템 시간을 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerysystemtime~r1"
---

## 공식 설명

> The KeQuerySystemTime routine obtains the current system time.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `CurrentTime` | out | Pointer to LARGE_INTEGER variable that receives the current time. |  |

## 출처

- Microsoft Learn: [KeQuerySystemTime](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kequerysystemtime~r1)
