---
title: "IoDeleteController"
ko: "컨트롤러 객체 삭제"
kind: function
summary: "IoDeleteController 루틴은 주어진 컨트롤러 객체를 시스템에서 제거하며, 예를 들어 이를 생성한 드라이버가 언로드될 때 사용한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodeletecontroller"
---

## 공식 설명

> The IoDeleteController routine removes a given controller object from the system, for example, when the driver that created it is being unloaded.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `ControllerObject` | in | Pointer to the controller object to be released. |  |

## 출처

- Microsoft Learn: [IoDeleteController](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iodeletecontroller)
