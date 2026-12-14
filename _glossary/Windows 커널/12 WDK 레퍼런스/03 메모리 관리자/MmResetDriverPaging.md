---
title: "MmResetDriverPaging"
ko: "드라이버 페이징 상태 복원"
kind: function
summary: "MmResetDriverPaging 루틴은 드라이버 섹션의 페이지 가능 상태를 드라이버를 컴파일할 때 지정한 값으로 되돌린다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmresetdriverpaging"
---

## 공식 설명

> The MmResetDriverPaging routine resets the pageable status of a driver's sections to that specified when the driver was compiled.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AddressWithinSection` | in | A pointer to a virtual address in the driver (for example, the address of the DriverEntry routine). |  |

## 출처

- Microsoft Learn: [MmResetDriverPaging](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmresetdriverpaging)
