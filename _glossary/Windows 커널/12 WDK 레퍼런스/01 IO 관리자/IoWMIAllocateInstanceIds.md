---
title: "IoWMIAllocateInstanceIds"
ko: "WMI 인스턴스 ID 할당"
kind: function
summary: "IoWMIAllocateInstanceIds 루틴은 GUID에 대해 고유한 인스턴스 ID를 하나 이상 할당한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiallocateinstanceids"
---

## 공식 설명

> The IoWMIAllocateInstanceIds routine allocates one or more instance IDs that are unique to the GUID.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Guid` | in | Pointer to the GUID for which to generate instance identifiers. |  |
| `InstanceCount` | in | Specifies how many instance identifiers should be provided. |  |
| `FirstInstanceId` | out | Pointer to the first instance identifier that the driver should use. |  |

## 반환값

IoWMIAllocateInstanceIds returns a status code from the following list: Return code Description STATUS_SUCCESS Indicates that WMI successfully provided unique instance identifiers for the GUID specified.

## 출처

- Microsoft Learn: [IoWMIAllocateInstanceIds](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiallocateinstanceids)
