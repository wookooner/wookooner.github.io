---
title: "IoAssignArcName"
ko: "ARC 이름 심볼릭 링크 생성"
kind: function
summary: "IoAssignArcName 루틴은 물리 장치의 ARC 이름과 해당 장치 객체가 생성되었을 때의 이름 사이에 심볼릭 링크를 만든다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioassignarcname"
---

## 공식 설명

> The IoAssignArcName routine creates a symbolic link between the ARC name of a physical device and the name of the corresponding device object when it has been created.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ArcName` | in | Pointer to a buffer containing the ARC name of the device. |  |
| `DeviceName` | in | Pointer to a buffer containing the name of the device object, representing the same device. |  |

## 출처

- Microsoft Learn: [IoAssignArcName](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-ioassignarcname)
