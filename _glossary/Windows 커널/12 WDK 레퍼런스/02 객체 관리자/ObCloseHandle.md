---
title: "ObCloseHandle"
ko: "객체 핸들 닫기"
kind: function
summary: "ObCloseHandle 루틴은 객체 핸들을 닫는다."
defined_in: "wdm.h · Ntoskrnl.exe"
decl: wdm
module: "[[Object Manager]]"
related: ["[[ExGetPreviousMode]]", "[[IRP]]", "[[ZwClose]]", "[[NtCreateFile]]", "[[PreviousMode]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obclosehandle"
---

## 공식 설명

> The ObCloseHandle routine closes an object handle.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | Ntoskrnl.lib · Ntoskrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Handle` | in | A handle to a system-supplied object of any type. |  |
| `PreviousMode` | in | Specifies the previous processor mode of the thread that opened the handle. | [[PreviousMode]], [[PreviousMode]] |

## 반환값

ObCloseHandle returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [ObCloseHandle](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-obclosehandle)
