---
title: "MmPageEntireDriver"
ko: "드라이버 전체를 페이지 가능으로"
kind: function
summary: "MmPageEntireDriver 루틴은 드라이버 이미지를 구성하는 여러 섹션의 특성을 무시하고 드라이버의 모든 코드와 데이터를 페이지 가능하게 만든다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmpageentiredriver"
---

## 공식 설명

> The MmPageEntireDriver routine causes all of a driver's code and data to be made pageable, overriding the attributes of the various sections that make up the driver's image.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= APC_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 2000. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `AddressWithinSection` | in | Pointer to a virtual address within the driver (for example, the address of the DriverEntry routine). |  |

## 반환값

MmPageEntireDriver returns a pointer to the beginning of the driver image in memory.

## 출처

- Microsoft Learn: [MmPageEntireDriver](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmpageentiredriver)
