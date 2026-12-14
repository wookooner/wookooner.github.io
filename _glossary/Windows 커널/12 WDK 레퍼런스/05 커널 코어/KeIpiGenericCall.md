---
title: "KeIpiGenericCall"
ko: "모든 프로세서에서 루틴 실행"
kind: function
summary: "KeIpiGenericCall 루틴은 지정한 루틴이 모든 프로세서에서 동시에 실행되게 한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[ntoskrnl.exe]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keipigenericcall"
---

## 공식 설명

> The KeIpiGenericCall routine causes the specified routine to run on all processors simultaneously.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | < IPI_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `BroadcastFunction` | in | Pointer to an IpiGenericCall routine. |  |
| `Context` | in | Specifies the value to pass to IpiGenericCall when it is called. |  |

## 반환값

KeIpiGenericCall returns the value that IpiGenericCall returns on the source processor (the processor that called KeIpiGenericCall).

## 출처

- Microsoft Learn: [KeIpiGenericCall](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-keipigenericcall)
