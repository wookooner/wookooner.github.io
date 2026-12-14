---
title: "IoWMIQuerySingleInstanceMultiple"
ko: "여러 WMI 인스턴스 조회"
kind: function
summary: "IoWMIQuerySingleInstanceMultiple 루틴은 지정한 인스턴스 이름으로 지정한 WMI 클래스를 구현하는 모든 WMI 데이터 블록 인스턴스를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiquerysingleinstancemultiple"
---

## 공식 설명

> The IoWMIQuerySingleInstanceMultiple routine returns all WMI data block instances that implement the specified WMI classes with the specified instance names.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DataBlockObjectList` | in | Pointer to an array of pointers of WMI data block objects. |  |
| `InstanceNames` | in | Pointer to an array of UNICODE_STRING structures containing instance names. |  |
| `ObjectCount` | in | Specifies the number of entries in the arrays passed in the DataBlockObjectList and InstanceNames parameters. |  |
| `InOutBufferSize` | in, out | Pointer to a memory location that specifies the size of the buffer passed in the OutBuffer parameter. |  |
| `OutBuffer` | out, optional | Pointer to the buffer where the routine returns the WMI data. |  |

## 반환값

The routine returns an NTSTATUS code.

## 출처

- Microsoft Learn: [IoWMIQuerySingleInstanceMultiple](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiquerysingleinstancemultiple)
