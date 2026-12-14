---
title: "IoCsqInsertIrpEx"
ko: "확장 큐에 요청 삽입"
kind: "function"
aliases: []
summary: "삽입 컨텍스트와 확장 콜백을 사용해 큐에 IRP를 넣고 결과를 반환한다."
defined_in: "WDM 취소 안전 큐"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

삽입 컨텍스트와 확장 콜백을 사용해 큐에 IRP를 넣고 결과를 반환한다.

## 헷갈리는 점

삽입 성공 여부와 실제 I/O 처리 완료를 구분한다.

## 확인 방법

[Cancel-Safe IRP Queues - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/cancel-safe-irp-queues)에서 `IoCsqInsertIrpEx` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinsertirpex).

## 공식 레퍼런스 (Microsoft Learn)

> The IoCsqInsertIrpEx routine inserts an IRP into the driver's cancel-safe IRP queue.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL (see Remarks section) |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available in Windows Server 2003 and later versions of the Windows operating system. The routine is also available in the Csq.lib library that ships with the Windows Driver Kit (WDK) and the Driver Development Kit (DDK) for Windows Server 2003. Drivers that must also work for on Windows XP, Windows 2000, and Windows 98/Me can instead link to Csq.lib to use the routine. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Csq` | in, out | Pointer to the IO_CSQ structure for the driver's cancel-safe IRP queue. |  |
| `Irp` | in, out | Pointer to the IRP to be queued. |  |
| `Context` | out, optional | Pointer to an IO_CSQ_IRP_CONTEXT structure. |  |
| `InsertContext` | in, optional | Pointer to a driver-defined context value. |  |

### 반환값

If the Csq parameter was initialized with IoCsqInitialize, IoCsqInsertIrpEx always returns STATUS_SUCCESS.

### 출처

- Microsoft Learn: [IoCsqInsertIrpEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iocsqinsertirpex)
