---
title: "MmMapIoSpaceEx"
ko: "보호 지정 물리 주소 매핑"
kind: function
summary: "MmMapIoSpaceEx 루틴은 지정한 페이지 보호를 사용하여 지정한 물리 주소 범위를 비페이지 시스템 공간에 매핑한다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[Memory Manager]]"
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospaceex"
---

## 공식 설명

> The MmMapIoSpaceEx routine maps the given physical address range to non-paged system space using the specified page protection.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | <= DISPATCH_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Available starting with Windows 10. |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `PhysicalAddress` | in | Specifies the starting physical address of the I/O range to be mapped. |  |
| `NumberOfBytes` | in | Specifies a value greater than zero, indicating the number of bytes to be mapped. |  |
| `Protect` | in | Flag bits that specify the protection to use for the mapped range. |  |

## 반환값

MmMapIoSpaceEx returns the base virtual address that maps the base physical address for the range.

## 출처

- Microsoft Learn: [MmMapIoSpaceEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-mmmapiospaceex)
