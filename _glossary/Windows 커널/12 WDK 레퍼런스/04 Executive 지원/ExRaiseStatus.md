---
title: "ExRaiseStatus"
ko: "상태 예외 발생"
kind: function
summary: "ExRaiseStatus 루틴은 I/O 요청을 처리하는 동안 발생하는 특정 오류를 처리하기 위해 구조적 예외 처리기를 제공하는 드라이버가 호출한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Executive Support]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exraisestatus"
---

## 공식 설명

> The ExRaiseStatus routine is called by drivers that supply structured exception handlers to handle particular errors that occur while they are processing I/O requests.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Status` | in | Specifies one of the system-defined STATUS_XXX values. |  |

## 출처

- Microsoft Learn: [ExRaiseStatus](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-exraisestatus)
