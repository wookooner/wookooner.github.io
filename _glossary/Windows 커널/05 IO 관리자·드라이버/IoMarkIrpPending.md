---
title: "IoMarkIrpPending"
ko: "IRP 보류 표시"
kind: "function"
aliases: []
summary: "요청 처리가 호출자가 돌아간 뒤에도 계속됨을 I/O 관리 규약에 맞춰 표시한다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
decl: wdm
---

## 어떻게 쓰이나

요청 처리가 호출자가 돌아간 뒤에도 계속됨을 I/O 관리 규약에 맞춰 표시한다.

## 헷갈리는 점

보류 표시는 요청의 완료가 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 `IoMarkIrpPending` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iomarkirppending).

## 공식 레퍼런스 (Microsoft Learn)

> The IoMarkIrpPending routine marks the specified IRP, indicating that a driver's dispatch routine subsequently returned STATUS_PENDING because further processing is required by other driver routines.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | Any level |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in, out | Pointer to the IRP to be marked as pending. |  |

### 출처

- Microsoft Learn: [IoMarkIrpPending](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iomarkirppending)
