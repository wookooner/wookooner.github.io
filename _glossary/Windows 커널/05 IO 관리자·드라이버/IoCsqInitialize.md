---
title: "IoCsqInitialize"
ko: "취소 안전 큐 초기화"
kind: "function"
aliases: []
summary: "드라이버가 제공하는 삽입·제거·잠금·취소 완료 콜백을 IO_CSQ와 연결한다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

드라이버가 제공하는 삽입·제거·잠금·취소 완료 콜백을 IO_CSQ와 연결한다.

## 헷갈리는 점

초기화했다고 특정 IRP가 큐에 들어가지는 않는다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqInitialize` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinitialize).

## 공식 레퍼런스 (Microsoft Learn)

> The IoCsqInitialize routine initializes the driver's cancel-safe IRP queue dispatch table.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows XP and later versions of the Windows operating system. Drivers that must also work for Windows 2000 and Windows 98/Me can instead link to Csq.lib to use the routine. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | out | Pointer to the IO_CSQ structure to be initialized by IoCsqInitialize. |  |
| `CsqInsertIrp` | in | Pointer to the driver-defined CsqInsertIrp function for the driver's cancel-safe IRP queue. |  |
| `CsqRemoveIrp` | in | Pointer to the driver-defined CsqRemoveIrp function for the driver's cancel-safe IRP queue. |  |
| `CsqPeekNextIrp` | in | Pointer to the driver-defined CsqPeekNextIrp function for the driver's cancel-safe IRP queue. |  |
| `CsqAcquireLock` | in | Pointer to the driver-defined CsqAcquireLock function for the driver's cancel-safe IRP queue. |  |
| `CsqReleaseLock` | in | Pointer to the driver-defined CsqReleaseLock function for the driver's cancel-safe IRP queue. |  |
| `CsqCompleteCanceledIrp` | in | Pointer to the driver-defined CsqCompleteCanceledIrp function for the driver's cancel-safe IRP queue. |  |

### 반환값

This routine returns STATUS_SUCCESS on success, or the appropriate NTSTATUS error code on failure.

### 출처

- Microsoft Learn: [IoCsqInitialize](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinitialize)
