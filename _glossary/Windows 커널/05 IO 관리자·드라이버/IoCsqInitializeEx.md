---
title: "IoCsqInitializeEx"
ko: "확장 취소 안전 큐 초기화"
kind: "function"
aliases: []
summary: "삽입 결과를 보고할 수 있는 확장 콜백을 사용해 취소 안전 큐를 구성한다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

삽입 결과를 보고할 수 있는 확장 콜백을 사용해 취소 안전 큐를 구성한다.

## 헷갈리는 점

기본 초기화 함수와 삽입 콜백의 호출 규약이 다르다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqInitializeEx` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinitializeex).

## 공식 레퍼런스 (Microsoft Learn)

> The IoCsqInitializeEx routine initializes the dispatch table for a cancel-safe IRP queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of the Windows operating system. The routine is also available in the Csq.lib library that ships with the Windows Driver Kit (WDK) and the Driver Development Kit (DDK) for Windows Server 2003. Drivers that must also work on Windows XP, Windows 2000, and Windows 98/Me can instead link to Csq.lib to use the routine. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | out | Pointer to the IO_CSQ structure to be initialized by IoCsqInitializeEx. |  |
| `CsqInsertIrp` | in | Pointer to the driver-defined CsqInsertIrpEx function for the driver's cancel-safe IRP queue. |  |
| `CsqRemoveIrp` | in | Pointer to the driver-defined CsqRemoveIrp function for the driver's cancel-safe IRP queue. |  |
| `CsqPeekNextIrp` | in | Pointer to the driver-defined CsqPeekNextIrp function for the driver's cancel-safe IRP queue. |  |
| `CsqAcquireLock` | in | Pointer to the driver-defined CsqAcquireLock function for the driver's cancel-safe IRP queue. |  |
| `CsqReleaseLock` | in | Pointer to the driver-defined CsqReleaseLock function for the driver's cancel-safe IRP queue. |  |
| `CsqCompleteCanceledIrp` | in | Pointer to the driver-defined CsqCompleteCanceledIrp function for the driver's cancel-safe IRP queue. |  |

### 반환값

IoCsqInitializeEx returns STATUS_SUCCESS on success, or the appropriate error code on failure.

### 출처

- Microsoft Learn: [IoCsqInitializeEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinitializeex)
