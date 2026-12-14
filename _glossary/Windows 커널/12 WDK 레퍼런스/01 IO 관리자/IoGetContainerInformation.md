---
title: "IoGetContainerInformation"
ko: "컨테이너 정보 조회"
kind: function
summary: "IoGetContainerInformation 루틴은 사용자 세션의 현재 상태에 대한 정보를 제공한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcontainerinformation"
---

## 공식 설명

> The IoGetContainerInformation routine provides information about the current state of a user session.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows 7 and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `InformationClass` | in | Specifies the class of events for which the caller (driver) requests information. |  |
| `ContainerObject` | in, optional | A pointer to an opaque, system object supplied by the I/O manager. |  |
| `Buffer` | in, out | A pointer to a caller-allocated buffer into which this routine writes the state information for the event class specified by InformationClass. |  |
| `BufferLength` | in | The size, in bytes, of the buffer pointed to by Buffer. |  |

## 반환값

IoGetContainerInformation returns STATUS_SUCCESS if the call is successful.

## 출처

- Microsoft Learn: [IoGetContainerInformation](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetcontainerinformation)
