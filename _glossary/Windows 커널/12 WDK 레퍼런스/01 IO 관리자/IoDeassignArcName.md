---
title: "IoDeassignArcName"
ko: "ARC 이름 심볼릭 링크 제거"
kind: function
summary: "IoDeassignArcName 루틴은 장치의 ARC 이름과 명명된 장치 객체 사이의 심볼릭 링크를 제거한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodeassignarcname"
---

## 공식 설명

> The IoDeassignArcName routine removes a symbolic link between the ARC name for a device and the named device object.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ArcName` | in | Pointer to a buffered Unicode string that is the ARC name. |  |

## 출처

- Microsoft Learn: [IoDeassignArcName](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodeassignarcname)
