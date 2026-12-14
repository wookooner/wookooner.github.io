---
title: "KeBugCheck"
ko: "시스템 버그 체크 발생"
kind: function
summary: "KeBugCheck 루틴은 호출자가 계속 실행하면 시스템을 손상시킬 복구 불가능한 불일치를 발견했을 때 시스템을 제어된 방식으로 중단시킨다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kebugcheck"
---

## 공식 설명

> The KeBugCheck routine brings down the system in a controlled manner when the caller discovers an unrecoverable inconsistency that would corrupt the system if the caller continued to run.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BugCheckCode` | in | Specifies a value that indicates the reason for the bug check. |  |

## 출처

- Microsoft Learn: [KeBugCheck](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-kebugcheck)
