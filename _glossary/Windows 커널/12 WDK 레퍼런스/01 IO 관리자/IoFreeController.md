---
title: "IoFreeController"
ko: "컨트롤러 객체 해제"
kind: function
summary: "IoFreeController 루틴은 드라이버가 I/O 요청을 완료했을 때 이전에 할당된 컨트롤러 객체를 해제한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iofreecontroller"
---

## 공식 설명

> The IoFreeController routine releases a previously allocated controller object when the driver has completed an I/O request.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ControllerObject` | in | Pointer to the driver's controller object, which was allocated for the current I/O operation on a particular device by calling IoAllocateController. |  |

## 출처

- Microsoft Learn: [IoFreeController](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iofreecontroller)
