---
title: "IoWMIQueryAllData"
ko: "지정 WMI 클래스의 모든 데이터 블록 반환"
kind: function
summary: "IoWMIQueryAllData 루틴은 지정한 WMI 클래스를 구현하는 모든 WMI 데이터 블록을 반환한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiqueryalldata"
---

## 공식 설명

> The IoWMIQueryAllData routine returns all WMI data blocks that implement a given WMI class.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Microsoft Windows XP and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DataBlockObject` | in | Pointer to a WMI data block object. |  |
| `InOutBufferSize` | in, out | Pointer to a memory location that specifies the size of the buffer passed in the OutBuffer parameter. |  |
| `OutBuffer` | out, optional | Pointer to the buffer where the routine returns the WMI data. |  |

## 반환값

The routine returns an NTSTATUS code.

## 출처

- Microsoft Learn: [IoWMIQueryAllData](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiqueryalldata)
