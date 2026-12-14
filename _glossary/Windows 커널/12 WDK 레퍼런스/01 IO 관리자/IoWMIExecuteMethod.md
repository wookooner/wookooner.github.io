---
title: "IoWMIExecuteMethod"
ko: "WMI 메서드 실행"
kind: function
summary: "IoWMIExecuteMethod 루틴은 지정한 WMI 데이터 블록 인스턴스에서 WMI 클래스 메서드를 실행한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiexecutemethod"
---

## 공식 설명

> The IoWMIExecuteMethod routine runs a WMI class method on the specified WMI data block instance.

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
| `MethodId` | in | Specifies the method item ID for the method to be set. |  |
| `InBufferSize` | in | Specifies the size, in bytes, of input data for the method. |  |
| `OutBufferSize` | in, out | Pointer to a ULONG that specifies the expected size, bytes, of the data output by the method. |  |
| `InOutBuffer` | in, out | Pointer to the buffer where the caller passes the WMI method's input data, and receives the WMI method's output data. |  |

## 반환값

The routine returns an NTSTATUS code.

## 출처

- Microsoft Learn: [IoWMIExecuteMethod](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iowmiexecutemethod)
