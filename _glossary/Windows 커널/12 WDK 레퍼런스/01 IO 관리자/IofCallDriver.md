---
title: "IofCallDriver"
ko: "IRP를 드라이버에 전달"
kind: function
summary: "IoCallDriver를 대신 호출해야 한다. 지정한 장치 객체와 연결된 드라이버로 IRP를 보낸다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoAllocateIrp]]", "[[IoBuildAsynchronousFsdRequest]]", "[[IoBuildDeviceIoControlRequest]]", "[[IoBuildSynchronousFsdRequest]]", "[[IoSetCompletionRoutine]]", "[[IO_STACK_LOCATION]]", "[[IO_COMPLETION_ROUTINE]]", "[[IoCallDriver]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofcalldriver"
---

## 공식 설명

> Call **IoCallDriver** instead. Sends an IRP to the driver associated with a specified device object.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DeviceObject` |  |  |  |
| `Irp` |  |  |  |

## 반환값

Returns an appropriate NTSTATUS value.

## 출처

- Microsoft Learn: [IofCallDriver](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iofcalldriver)
