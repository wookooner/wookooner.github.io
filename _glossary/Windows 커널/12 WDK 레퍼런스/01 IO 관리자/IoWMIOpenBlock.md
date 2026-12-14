---
title: "IoWMIOpenBlock"
ko: "WMI 데이터 블록 열기"
kind: function
summary: "IoWMIOpenBlock 루틴은 지정한 WMI 클래스의 WMI 데이터 블록 객체를 연다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiopenblock"
---

## 공식 설명

> The IoWMIOpenBlock routine opens the WMI data block object for the specified WMI class.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of the Windows operating system. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Guid` | in | Specifies the GUID for WMI class. |  |
| `DesiredAccess` | in | Specifies the desired access rights to the data block object. |  |
| `DataBlockObject` | out | Pointer to a memory location where the routine returns a pointer to the data block object. |  |

## 반환값

Returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

## 출처

- Microsoft Learn: [IoWMIOpenBlock](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiopenblock)
