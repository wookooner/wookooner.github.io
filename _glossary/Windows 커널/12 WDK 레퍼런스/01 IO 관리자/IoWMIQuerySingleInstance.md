---
title: "IoWMIQuerySingleInstance"
ko: "WMI 데이터 블록 인스턴스 조회"
kind: function
summary: "IoWMIQuerySingleInstance 루틴은 WMI 데이터 블록의 지정한 인스턴스를 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiquerysingleinstance"
---

## 공식 설명

> The IoWMIQuerySingleInstance routine returns the specified instance of a WMI data block.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DataBlockObject` | in | Pointer to a WMI data block object. |  |
| `InstanceName` | in | Specifies the name of the instance of the data block. |  |
| `InOutBufferSize` | in, out | Pointer to a memory location that specifies the size of the buffer passed in the OutBuffer parameter. |  |
| `OutBuffer` | out, optional | Pointer to the buffer where the routine returns the WMI data. |  |

## 반환값

The routine returns an NTSTATUS code.

## 출처

- Microsoft Learn: [IoWMIQuerySingleInstance](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiquerysingleinstance)
