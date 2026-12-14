---
title: "IoWMIQueryAllDataMultiple"
ko: "여러 WMI 클래스의 모든 데이터 블록 반환"
kind: function
summary: "IoWMIQueryAllDataMultiple 루틴은 WMI 클래스 집합 중 하나를 구현하는 모든 WMI 데이터 블록을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiqueryalldatamultiple"
---

## 공식 설명

> The IoWMIQueryAllDataMultiple routine returns all WMI data blocks that implement one of a set of WMI classes.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DataBlockObjectList` | in | Pointer to an array of pointers to WMI data block objects. |  |
| `ObjectCount` | in | Specifies the number of entries in the array passed in the DataBlockObjectList parameter. |  |
| `InOutBufferSize` | in, out | Pointer to a memory location that specifies the size of the buffer passed in the OutBuffer parameter. |  |
| `OutBuffer` | out, optional | Pointer to the buffer where the routine returns the WMI data. |  |

## 반환값

The routine returns an NTSTATUS code.

## 출처

- Microsoft Learn: [IoWMIQueryAllDataMultiple](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiqueryalldatamultiple)
