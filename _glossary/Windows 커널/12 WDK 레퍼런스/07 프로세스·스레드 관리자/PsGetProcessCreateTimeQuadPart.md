---
title: "PsGetProcessCreateTimeQuadPart"
ko: "프로세스 생성 시각 조회"
kind: function
summary: "PsGetProcessCreateTimeQuadPart 루틴은 프로세스가 생성된 시각을 나타내는 LONGLONG 값을 반환한다."
defined_in: "ntddk.h · Ntoskrnl.exe"
decl: ntddk
module: "[[Process Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocesscreatetimequadpart"
---

## 공식 설명

> The PsGetProcessCreateTimeQuadPart routine returns a LONGLONG value that represents the time at which the process was created.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | Any level |
| 라이브러리 | Ntoskrnl.lib · Ntoskrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of Windows. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Process` | in | A pointer to the EPROCESS structure that represents the process. |  |

## 반환값

PsGetProcessCreateTimeQuadPart returns the process creation time, in 100-nanosecond intervals, since January 1, 1601.

## 출처

- Microsoft Learn: [PsGetProcessCreateTimeQuadPart](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-psgetprocesscreatetimequadpart)
