---
title: "IoGetDriverObjectExtension"
ko: "드라이버 객체 확장 조회"
kind: function
summary: "IoGetDriverObjectExtension 루틴은 이전에 할당한 드라이버별 컨텍스트 영역을 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverobjectextension"
---

## 공식 설명

> The IoGetDriverObjectExtension routine retrieves a previously allocated per-driver context area.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `DriverObject` | in | Specifies the driver object with which the context area is associated. |  |
| `ClientIdentificationAddress` | in | Specifies the unique identifier, provided when it was allocated, of the context area to be retrieved. |  |

## 반환값

IoGetDriverObjectExtension returns a pointer to the context area, if any or returns NULL.

## 출처

- Microsoft Learn: [IoGetDriverObjectExtension](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverobjectextension)
