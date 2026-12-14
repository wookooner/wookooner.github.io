---
title: "IoWMISetSingleItem"
ko: "WMI 인스턴스 단일 속성 설정"
kind: function
summary: "IoWMISetSingleItem 루틴은 지정한 WMI 클래스 및 인스턴스 이름과 일치하는 데이터 블록 인스턴스의 단일 속성을 설정한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmisetsingleitem"
---

## 공식 설명

> The IoWMISetSingleItem routine sets a single property in the data block instance that matches the specified WMI class and instance name.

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
| `DataItemId` | in | Specifies the data item ID for the property to be set. |  |
| `Version` | in | Reserved for future use. |  |
| `ValueBufferSize` | in | Specifies the size, in bytes, of the buffer passed in the ValueBuffer parameter. |  |
| `ValueBuffer` | in | Pointer to the buffer that contains the new value for the property specified by the DataItemId parameter. |  |

## 반환값

The routine returns an NTSTATUS code.

## 출처

- Microsoft Learn: [IoWMISetSingleItem](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmisetsingleitem)
