---
title: "IoGetIommuInterface"
ko: "IOMMU 인터페이스 조회"
kind: function
summary: "IOMMU 루틴에 대한 포인터를 포함하는 인터페이스에 대한 포인터를 가져온다."
defined_in: "wdm.h · NtosKrnl.exe"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoGetIommuInterfaceEx]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiommuinterface"
---

## 공식 설명

> Retrieves a pointer to the interface that contains pointers to IOMMU routines.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |
| IRQL | PASSIVE_LEVEL |
| 라이브러리 | NtosKrnl.lib · NtosKrnl.exe |
| 최소 지원 | Windows 10, version 1803 |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Version` |  |  |  |
| `InterfaceOut` |  |  |  |

## 반환값

This function returns NTKERNELAPI NTSTATUS.

## 출처

- Microsoft Learn: [IoGetIommuInterface](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiommuinterface)
