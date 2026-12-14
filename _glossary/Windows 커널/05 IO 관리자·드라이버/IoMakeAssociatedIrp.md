---
title: "IoMakeAssociatedIrp"
ko: "연관 IRP 생성"
kind: "function"
aliases: []
summary: "상위 요청을 나누어 처리하기 위해 마스터 IRP와 연관된 IRP를 만든다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
decl: ntddk
---

## 어떻게 쓰이나

상위 요청을 나누어 처리하기 위해 마스터 IRP와 연관된 IRP를 만든다.

## 헷갈리는 점

모든 드라이버가 임의로 사용하는 일반 복제 API가 아니다.

## 확인 방법

[_IRP (wdm.h) - Windows drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp)에서 `IoMakeAssociatedIrp` 표기를 확인한다. [Microsoft DDI 정의](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iomakeassociatedirp).

## 공식 레퍼런스 (Microsoft Learn)

> This routine is reserved for use by file systems and file system filter drivers.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

### 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Irp` | in | Pointer to the master IRP that was input to a highest-level driver's Dispatch routine. |  |
| `StackSize` | in | Specifies the number of stack locations to be allocated for the associated IRP. |  |

### 반환값

IoMakeAssociatedIrp returns a pointer to the associated IRP or returns a NULL pointer if an IRP cannot be allocated.

### 출처

- Microsoft Learn: [IoMakeAssociatedIrp](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iomakeassociatedirp)
