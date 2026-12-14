---
title: "KeBugCheckEx"
ko: "버그 체크로 시스템 중지"
kind: function
summary: "호출자가 계속 실행하면 시스템을 손상시킬 복구 불가능한 불일치를 발견했을 때 시스템을 통제된 방식으로 중지시킨다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kebugcheckex"
---

## 공식 설명

> The KeBugCheckEx routine brings down the system in a controlled manner when the caller discovers an unrecoverable inconsistency that would corrupt the system if the caller continued to run.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 2000 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BugCheckCode` | in | Specifies a value that indicates the reason for the bug check. |  |
| `BugCheckParameter1` | in |  |  |
| `BugCheckParameter2` | in |  |  |
| `BugCheckParameter3` | in |  |  |
| `BugCheckParameter4` | in | The four BugCheckParameterX values supply additional information, such as the address and data where a memory-corruption error occurred, depending on the value of BugCheckCode. |  |

## 출처

- Microsoft Learn: [KeBugCheckEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-kebugcheckex)
