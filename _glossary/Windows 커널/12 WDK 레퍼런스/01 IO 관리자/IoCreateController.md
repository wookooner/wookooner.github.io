---
title: "IoCreateController"
ko: "컨트롤러 객체 생성"
kind: function
summary: "IoCreateController 루틴은 드라이버가 정한 크기의 컨트롤러 확장을 가진 컨트롤러 객체에 메모리를 할당하고 초기화한다."
defined_in: "ntddk.h · NtosKrnl.exe"
decl: ntddk
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatecontroller"
---

## 공식 설명

> The IoCreateController routine allocates memory for and initializes a controller object with a controller extension of a driver-determined size.

| 항목 | 값 |
|---|---|
| 헤더 | `ntddk.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Size` | in | Specifies the number of bytes to be allocated for the controller extension. |  |

## 반환값

IoCreateController returns a pointer to the controller object or a NULL pointer if memory could not be allocated for the requested device extension.

## 출처

- Microsoft Learn: [IoCreateController](https://learn.microsoft.com/windows-hardware/drivers/ddi/ntddk/nf-ntddk-iocreatecontroller)
