---
title: "IoGetIommuInterfaceEx"
ko: "IOMMU 인터페이스 조회(Ex)"
kind: function
summary: "IOMMU 루틴 집합을 포함하는 확장 인터페이스에 대한 포인터를 가져온다."
defined_in: "wdm.h"
decl: wdm
module: "[[I/O Manager]]"
related: ["[[IoGetIommuInterface]]"]
autolink: false
status: draft
source: "https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiommuinterfaceex"
---

## 공식 설명

> Retrieves a pointer to the extended interface that contains a set of IOMMU routines.

| 항목 | 값 |
|---|---|
| 헤더 | `wdm.h` |

## 매개변수

| 이름 | 방향 | 원문 설명 | 관련 |
|---|---|---|---|
| `Version` | *In* |  |  |
| `Flags` | *In* |  |  |
| `InterfaceOut` | *Out* |  |  |

## 반환값

This function returns NTKERNELAPI NTSTATUS.

## 출처

- Microsoft Learn: [IoGetIommuInterfaceEx](https://learn.microsoft.com/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetiommuinterfaceex)
